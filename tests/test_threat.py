import gzip
import json
import os
import subprocess
import tempfile
import unittest
from pathlib import Path
from unittest.mock import patch

from cybersecassist.security.accounts import login_user, set_account
from cybersecassist.services.incidents import store as incidents
from cybersecassist.threat import snapshots

KEV = {"dateReleased": "2026-12-18T10:00:00Z", "vulnerabilities": [
    {"cveID": "CVE-2024-3400", "vendorProject": "Palo Alto Networks", "product": "PAN-OS", "vulnerabilityName": "Injection",
     "dateAdded": "2024-04-12", "dueDate": "2024-04-19", "requiredAction": "Patch.", "knownRansomwareCampaignUse": "Known"}]}


def nvd(score, stamp):
    return gzip.compress(json.dumps({"timestamp": stamp + "T00:00:00.000", "vulnerabilities": [{"cve": {
        "id": "CVE-2024-3400", "published": "2024-04-12T08:15", "lastModified": stamp, "vulnStatus": "Analyzed",
        "descriptions": [{"lang": "en", "value": "Command injection."}], "references": [{"url": "https://example.test/a"}],
        "metrics": {"cvssMetricV31": [{"type": "Primary", "source": "nvd@nist.gov", "cvssData": {
            "version": "3.1", "baseScore": score, "vectorString": "CVSS:3.1/AV:N", "baseSeverity": "CRITICAL"}}]},
        "configurations": [{"nodes": [{"cpeMatch": [{"vulnerable": True, "criteria": "cpe:2.3:o:paloaltonetworks:pan-os:*:*:*:*:*:*:*:*",
                                                    "versionStartIncluding": "10.2.0", "versionEndExcluding": "10.2.9"}]}]}]}}]}).encode())


EPSS = gzip.compress(b"#model_version:v2025,score_date:2026-12-21T00:00:00+0000\ncve,epss,percentile\nCVE-2024-3400,0.94,0.999\n")


def fake_download(url, target):
    if "known_exploited" in url:
        content = json.dumps(KEV).encode()
    elif "nvdcve" in url:
        content = nvd(10.0, "2026-12-22") if "modified" in url else nvd(9.0, "2026-12-01")
    elif "epss" in url:
        content = EPSS
    else:
        content = b"https://Bad.example/login/\nhttps://bad.example/other#x\n"
    Path(target).write_bytes(content)


class ThreatCase(unittest.TestCase):
    """Dossier de données temporaire avec les quatre flux chargés."""

    def setUp(self):
        directory = tempfile.TemporaryDirectory()
        self.addCleanup(directory.cleanup)
        self.root = Path(directory.name)
        environment = patch.dict(os.environ, {"CYBERSEC_DATA_DIR": str(self.root)})
        environment.start()
        self.addCleanup(environment.stop)
        self.report = snapshots.sync(first_year=2025, download=fake_download)


class SnapshotTests(ThreatCase):
    def test_feeds_are_loaded_with_their_own_date(self):
        self.assertTrue(all(r.startswith("ok") for r in self.report.values()), self.report)
        state = snapshots.status()
        self.assertEqual({k: v["snapshot_date"] for k, v in state.items() if k != "openphish"},
                         {"kev": "2026-12-18", "nvd": "2026-12-22", "epss": "2026-12-21"})

    def test_lookups_keep_cvss_kev_and_epss_separate(self):
        record = snapshots.lookup_cve(["voir cve-2024-3400"])["results"][0]
        self.assertEqual((record["cvss"]["score"], record["cvss"]["severity"]), (10.0, "CRITICAL"))  # « modified » l’emporte.
        self.assertTrue(snapshots.check_kev(["CVE-2024-3400"])["results"][0]["listed"])
        self.assertEqual(snapshots.get_epss(["CVE-2024-3400"])["results"][0]["probability_30_days"], 0.94)
        unknown = snapshots.lookup_cve(["CVE-2020-0001"])["results"][0]
        self.assertFalse(unknown["found"])
        self.assertIn("ne prouve pas", unknown["note"])
        with self.assertRaises(ValueError):
            snapshots.lookup_cve(["'; DROP TABLE nvd"])

    def test_affected_versions_are_grouped_and_a_cut_list_is_announced(self):
        def exact(version):
            return {"criteria": f"cpe:2.3:o:paloaltonetworks:pan-os:{version}:-:*:*:*:*:*:*"}
        self.assertEqual(snapshots.lookup_cve(["CVE-2024-3400"])["results"][0]["affected_versions"], {"paloaltonetworks pan-os": ["≥ 10.2.0, < 10.2.9"]})
        few = snapshots.affected_versions([exact("10.2.0"), exact("10.2.0"), exact("11.0.1")])
        self.assertEqual(few["affected_versions"], {"paloaltonetworks pan-os": ["10.2.0", "11.0.1"]})
        self.assertNotIn("incomplète", few["affected_note"])
        many = snapshots.affected_versions([exact(f"1.{n}") for n in range(60)])
        self.assertEqual(len(many["affected_versions"]["paloaltonetworks pan-os"]), snapshots.MAX_VERSIONS)
        self.assertIn("incomplète", many["affected_note"])
        self.assertEqual(snapshots.affected_versions([]), {})

    def test_asset_is_not_cleared_by_a_cut_version_list(self):
        kev, count = {"vendor": "V", "product": "P", "name": "n", "due_date": "", "ransomware_use": "Unknown"}, 60
        path = self.root / "security.sqlite"
        set_account(path, "soc", "mot-de-test-fictif", "analyst", "soc")
        with incidents.database(path) as db:
            db.execute("INSERT INTO assets(id,name,team,internet,software) VALUES('SRV-X-01','x','soc',0,?)",
                       (json.dumps([{"vendor": "V", "product": "P", "cpe": "p", "version": "9.9"}]),))
        for count, expected in ((59, []), (60, ["to_verify"])):
            listed = [{"criteria": f"cpe:2.3:a:v:p:1.{n}:*:*:*:*:*:*:*"} for n in range(count)]
            with snapshots.database() as db:
                db.execute("INSERT OR REPLACE INTO kev(cve,record) VALUES('CVE-2099-0001',?)", (json.dumps(kev),))
                db.execute("INSERT OR REPLACE INTO nvd(cve,record) VALUES('CVE-2099-0001',?)", (json.dumps({"affected": listed}),))
            token = login_user(path, "soc", "mot-de-test-fictif")
            self.assertEqual([e["version_check"] for e in incidents.asset_exposure(path, token, "SRV-X-01")["exposures"]], expected)

    def test_phishing_feed_matches_url_then_host(self):
        self.assertEqual(snapshots.known_phishing("https://bad.example/login")[0], "url")
        self.assertEqual(snapshots.known_phishing("https://bad.example/new")[0], "host")
        self.assertIsNone(snapshots.known_phishing("https://good.example/")[0])

    def test_a_failed_or_corrupt_feed_keeps_the_previous_snapshot(self):
        def broken(url, target):
            if "epss" in url:
                raise subprocess.CalledProcessError(22, "curl")
            Path(target).write_bytes(b"<html>erreur</html>")
        report = snapshots.sync(first_year=2025, only=["kev", "epss"], download=broken)
        self.assertTrue(all(r.startswith("échec") for r in report.values()))
        self.assertTrue(snapshots.check_kev(["CVE-2024-3400"])["results"][0]["listed"])

    def test_missing_snapshot_is_stated(self):
        with patch.dict(os.environ, {"CYBERSEC_DATA_DIR": str(self.root / "vide")}):
            result = snapshots.check_kev(["CVE-2024-3400"])
        self.assertEqual((result["available"], result["results"]), (False, []))


if __name__ == "__main__":
    unittest.main()
