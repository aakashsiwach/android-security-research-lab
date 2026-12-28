"""Safe, offline Android manifest checks for APK files.

This module performs static inspection only. It does not install, execute,
modify, exploit, or communicate with the analyzed application.
"""
from __future__ import annotations

import argparse
import json
import sys
import xml.etree.ElementTree as ET
import zipfile
from dataclasses import asdict, dataclass
from pathlib import Path
from typing import Any

ANDROID_NS = "http://schemas.android.com/apk/res/android"
A = f"{{{ANDROID_NS}}}"
DANGEROUS_PERMISSIONS = {
    "android.permission.READ_CALENDAR", "android.permission.WRITE_CALENDAR",
    "android.permission.CAMERA", "android.permission.READ_CONTACTS",
    "android.permission.WRITE_CONTACTS", "android.permission.GET_ACCOUNTS",
    "android.permission.ACCESS_FINE_LOCATION", "android.permission.ACCESS_COARSE_LOCATION",
    "android.permission.RECORD_AUDIO", "android.permission.READ_PHONE_STATE",
    "android.permission.READ_CALL_LOG", "android.permission.WRITE_CALL_LOG",
    "android.permission.READ_SMS", "android.permission.RECEIVE_SMS",
    "android.permission.SEND_SMS", "android.permission.READ_EXTERNAL_STORAGE",
    "android.permission.WRITE_EXTERNAL_STORAGE", "android.permission.BODY_SENSORS",
}

@dataclass
class Finding:
    rule_id: str
    severity: str
    title: str
    detail: str
    recommendation: str
    evidence: str = ""

@dataclass
class AnalysisReport:
    file: str
    package: str | None
    min_sdk: str | None
    target_sdk: str | None
    permissions: list[str]
    findings: list[Finding]
    notes: list[str]

    def to_dict(self) -> dict[str, Any]:
        result = asdict(self)
        result["summary"] = {
            "total_findings": len(self.findings),
            "by_severity": {
                level: sum(f.severity == level for f in self.findings)
                for level in ("HIGH", "MEDIUM", "LOW", "INFO")
            },
        }
        return result


def _bool_attr(element: ET.Element | None, name: str, default: bool = False) -> bool:
    if element is None:
        return default
    value = element.attrib.get(A + name)
    if value is None:
        return default
    return value.lower() in {"true", "1"}


def _sdk_attr(root: ET.Element, name: str) -> str | None:
    uses_sdk = root.find("uses-sdk")
    if uses_sdk is None:
        return None
    return uses_sdk.attrib.get(A + name)


def analyze_manifest_xml(xml_text: str, filename: str = "<manifest>") -> AnalysisReport:
    """Analyze a decoded AndroidManifest.xml document."""
    try:
        root = ET.fromstring(xml_text)
    except ET.ParseError as exc:
        raise ValueError(f"Manifest XML is invalid: {exc}") from exc
    if root.tag != "manifest":
        raise ValueError("Expected the root XML element to be <manifest>.")

    package = root.attrib.get("package")
    app = root.find("application")
    permissions = sorted({
        node.attrib.get(A + "name", "")
        for node in list(root)
        if node.tag in {"uses-permission", "uses-permission-sdk-23", "uses-permission-sdk-m"}
        and node.attrib.get(A + "name")
    })
    findings: list[Finding] = []
    notes: list[str] = []

    if _bool_attr(app, "debuggable"):
        findings.append(Finding(
            "MANIFEST-001", "HIGH", "Debuggable application",
            "The application manifest explicitly enables android:debuggable.",
            "Disable debugging in release builds and verify the signed release artifact.",
            "android:debuggable=true",
        ))
    if _bool_attr(app, "allowBackup", default=True):
        findings.append(Finding(
            "MANIFEST-002", "MEDIUM", "Application backup is enabled or unspecified",
            "android:allowBackup is true or omitted (Android's default is true). Backup exposure depends on OS version, device policy, and backup configuration.",
            "Set an intentional backup policy; exclude sensitive data and validate behavior on supported Android versions.",
            "android:allowBackup=" + ("true" if _bool_attr(app, "allowBackup", default=True) else "unspecified"),
        ))
    if _bool_attr(app, "usesCleartextTraffic"):
        findings.append(Finding(
            "MANIFEST-003", "HIGH", "Cleartext network traffic permitted",
            "The application explicitly opts into cleartext traffic.",
            "Prefer HTTPS for all endpoints. If cleartext is required for a controlled use case, narrowly scope it with a Network Security Configuration.",
            "android:usesCleartextTraffic=true",
        ))

    if app is not None:
        if app.attrib.get(A + "networkSecurityConfig"):
            notes.append("A Network Security Configuration is referenced; inspect that XML separately.")
        for tag in ("activity", "activity-alias", "service", "receiver", "provider"):
            for component in app.findall(tag):
                name = component.attrib.get(A + "name", "<unnamed>")
                has_filter = component.find("intent-filter") is not None
                exported_value = component.attrib.get(A + "exported")
                # Android's implicit exported default depends on intent filters and platform/target rules.
                exported = exported_value.lower() == "true" if exported_value is not None else has_filter
                permission = component.attrib.get(A + "permission")
                if exported and not permission:
                    findings.append(Finding(
                        "MANIFEST-004", "MEDIUM", "Exported component has no component-level permission",
                        f"The {tag} component {name} is exported and does not declare android:permission. This is a review lead, not proof of an exploitable issue.",
                        "Confirm the component is intended to be externally reachable; enforce caller authorization and validate all incoming data.",
                        f"{tag}={name}; exported={exported_value or 'implicit'}",
                    ))

    for permission in permissions:
        if permission in DANGEROUS_PERMISSIONS:
            findings.append(Finding(
                "MANIFEST-005", "LOW", "Sensitive runtime permission declared",
                f"The app declares {permission}. A declaration alone does not prove misuse or that the permission is granted.",
                "Request permissions only when needed, explain the purpose, and minimize collection and retention.",
                permission,
            ))

    if not permissions:
        notes.append("No uses-permission declarations were found.")
    notes.append("Static manifest results are leads for manual validation, not proof of exploitability.")
    return AnalysisReport(
        file=filename,
        package=package,
        min_sdk=_sdk_attr(root, "minSdkVersion"),
        target_sdk=_sdk_attr(root, "targetSdkVersion"),
        permissions=permissions,
        findings=findings,
        notes=notes,
    )


def load_manifest_from_apk(apk_path: Path) -> tuple[str, str | None, str | None, str | None]:
    """Decode an APK manifest using the optional Androguard dependency."""
    try:
        from androguard.core.apk import APK  # type: ignore[import-not-found]
    except ImportError as exc:
        raise RuntimeError(
            "APK decoding requires Androguard. Install project dependencies with "
            "'python -m pip install -e .[apk]' or analyze a decoded XML manifest with --manifest."
        ) from exc
    apk = APK(str(apk_path))
    manifest = apk.get_android_manifest_xml()
    if manifest is None:
        raise ValueError("Androguard could not decode AndroidManifest.xml.")
    try:
        from lxml import etree
        xml_text = etree.tostring(manifest, encoding="unicode")
    except ImportError:
        xml_text = ET.tostring(manifest, encoding="unicode")
    return (
        xml_text,
        apk.get_package(),
        str(apk.get_min_sdk_version()) if apk.get_min_sdk_version() is not None else None,
        str(apk.get_target_sdk_version()) if apk.get_target_sdk_version() is not None else None,
    )


def render_markdown(report: AnalysisReport) -> str:
    data = report.to_dict()
    lines = [
        "# Android Static Analysis Report", "",
        f"- **File:** {report.file}",
        f"- **Package:** {report.package or 'Unknown'}",
        f"- **Minimum SDK:** {report.min_sdk or 'Not declared'}",
        f"- **Target SDK:** {report.target_sdk or 'Not declared'}",
        f"- **Findings:** {len(report.findings)}", "",
        "## Summary", "",
        "| Severity | Count |", "|---|---:|",
    ]
    for level, count in data["summary"]["by_severity"].items():
        lines.append(f"| {level} | {count} |")
    lines += ["", "## Findings", ""]
    if not report.findings:
        lines.append("No checks in this tool reported findings. This does not establish that the app is secure.")
    for item in report.findings:
        lines += [
            f"### [{item.severity}] {item.rule_id}: {item.title}", "",
            item.detail, "", f"**Evidence:** {item.evidence or 'N/A'}", "",
            f"**Recommendation:** {item.recommendation}", "",
        ]
    lines += ["## Permissions", ""]
    lines.extend([f"- {p}" for p in report.permissions] or ["- None found"])
    lines += ["", "## Notes", ""]
    lines.extend([f"- {note}" for note in report.notes])
    lines += ["", "---", "Generated by Android Security Research Lab. Validate all results manually."]
    return "\n".join(lines) + "\n"


def main(argv: list[str] | None = None) -> int:
    parser = argparse.ArgumentParser(
        description="Offline static checks for an Android APK or decoded manifest XML."
    )
    source = parser.add_mutually_exclusive_group(required=True)
    source.add_argument("--apk", type=Path, help="APK file to inspect (requires Androguard).")
    source.add_argument("--manifest", type=Path, help="Decoded AndroidManifest.xml file.")
    parser.add_argument("--format", choices=("json", "md"), default="json")
    parser.add_argument("--output", type=Path, help="Write report to this path; stdout if omitted.")
    args = parser.parse_args(argv)

    try:
        if args.manifest:
            xml_text = args.manifest.read_text(encoding="utf-8")
            report = analyze_manifest_xml(xml_text, str(args.manifest))
        else:
            if not args.apk.is_file() or not zipfile.is_zipfile(args.apk):
                raise ValueError("APK path must point to a readable ZIP/APK file.")
            xml_text, package, min_sdk, target_sdk = load_manifest_from_apk(args.apk)
            report = analyze_manifest_xml(xml_text, str(args.apk))
            report.package = package or report.package
            report.min_sdk = min_sdk or report.min_sdk
            report.target_sdk = target_sdk or report.target_sdk

        rendered = json.dumps(report.to_dict(), indent=2) + "\n" if args.format == "json" else render_markdown(report)
        if args.output:
            args.output.write_text(rendered, encoding="utf-8")
        else:
            sys.stdout.write(rendered)
        return 0
    except (OSError, ValueError, RuntimeError) as exc:
        print(f"error: {exc}", file=sys.stderr)
        return 2


if __name__ == "__main__":
    raise SystemExit(main())
