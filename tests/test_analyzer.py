import unittest

from androidsec.analyzer import analyze_manifest_xml, render_markdown

ANDROID = "http://schemas.android.com/apk/res/android"


class AnalyzerTests(unittest.TestCase):
    def test_flags_debuggable_and_cleartext(self):
        xml = f"""<manifest xmlns:android="{ANDROID}" package="org.example.demo">
          <uses-sdk android:minSdkVersion="23" android:targetSdkVersion="33" />
          <application android:debuggable="true" android:usesCleartextTraffic="true"
                       android:allowBackup="false" />
        </manifest>"""
        report = analyze_manifest_xml(xml, "fixture.xml")
        ids = {finding.rule_id for finding in report.findings}
        self.assertIn("MANIFEST-001", ids)
        self.assertIn("MANIFEST-003", ids)
        self.assertNotIn("MANIFEST-002", ids)
        self.assertEqual(report.package, "org.example.demo")

    def test_unspecified_allow_backup_uses_android_default(self):
        xml = f'<manifest xmlns:android="{ANDROID}" package="org.example.demo"><application /></manifest>'
        report = analyze_manifest_xml(xml)
        self.assertIn("MANIFEST-002", {finding.rule_id for finding in report.findings})

    def test_exported_component_is_review_lead(self):
        xml = f"""<manifest xmlns:android="{ANDROID}" package="org.example.demo">
          <application>
            <activity android:name=".DeepLinkActivity" android:exported="true" />
          </application>
        </manifest>"""
        report = analyze_manifest_xml(xml)
        finding = next(f for f in report.findings if f.rule_id == "MANIFEST-004")
        self.assertIn("not proof", finding.detail)

    def test_sensitive_permission_is_low_severity(self):
        xml = f"""<manifest xmlns:android="{ANDROID}" package="org.example.demo">
          <uses-permission android:name="android.permission.CAMERA" />
          <application android:allowBackup="false" />
        </manifest>"""
        report = analyze_manifest_xml(xml)
        finding = next(f for f in report.findings if f.rule_id == "MANIFEST-005")
        self.assertEqual(finding.severity, "LOW")

    def test_invalid_root_rejected(self):
        with self.assertRaises(ValueError):
            analyze_manifest_xml("<not-manifest />")

    def test_markdown_report(self):
        xml = f'<manifest xmlns:android="{ANDROID}" package="org.example.demo"><application android:debuggable="true" /></manifest>'
        output = render_markdown(analyze_manifest_xml(xml))
        self.assertIn("Android Static Analysis Report", output)
        self.assertIn("MANIFEST-001", output)


if __name__ == "__main__":
    unittest.main()
