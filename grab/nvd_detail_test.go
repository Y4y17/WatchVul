package grab

import (
	"encoding/json"
	"testing"

	"github.com/stretchr/testify/assert"
)

const nvdDetailSample = `{
  "id": "CVE-2026-0001",
  "metrics": {
    "cvssMetricV31": [{
      "source": "nvd@nist.gov",
      "type": "Primary",
      "cvssData": {
        "version": "3.1",
        "vectorString": "CVSS:3.1/AV:N/AC:L/PR:N/UI:N/S:U/C:H/I:H/A:H",
        "baseScore": 9.8,
        "baseSeverity": "CRITICAL"
      }
    }]
  },
  "configurations": [{
    "nodes": [{
      "cpeMatch": [{
        "vulnerable": true,
        "criteria": "cpe:2.3:a:apache:HTTP_server:2.4.55:*:*:*:*:*:*:*",
        "versionEndExcluding": "2.4.56"
      }]
    }]
  }],
  "references": [
    {"url": "https://example.com/advisory", "tags": ["Vendor Advisory"]},
    {"url": "https://github.com/org/repo-exploit", "tags": ["Exploit"]}
  ]
}`

func TestNVDDetailExtraction(t *testing.T) {
	var cve nvdCVE
	assert.NoError(t, json.Unmarshal([]byte(nvdDetailSample), &cve))

	score, vector := extractCvss(cve)
	assert.Equal(t, 9.8, score)
	assert.Equal(t, "CVSS:3.1/AV:N/AC:L/PR:N/UI:N/S:U/C:H/I:H/A:H", vector)

	entries := extractCpeEntries(cve)
	assert.Len(t, entries, 1)
	assert.Equal(t, "apache", entries[0].Vendor)
	assert.Equal(t, "HTTP_server", entries[0].Product)
	assert.Equal(t, "2.4.56", entries[0].VersionEndExcluding)

	poc := extractPocLinks(cve)
	assert.Len(t, poc, 1)
	assert.Contains(t, poc[0], "exploit")
}
