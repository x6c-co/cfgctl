package main

import "github.com/x6c-co/cfgctl/internal/rqlite"

// Row-write statements for push/site. Each stamps the row with the new version;
// the meta seed + CAS bump are added by commit (apply.go).

func upsertGlobal(version int64, valuesData string) rqlite.Statement {
	return rqlite.S(
		`INSERT INTO caddy_config_global(id, version, values_data) VALUES(1, ?, ?)
		 ON CONFLICT(id) DO UPDATE SET version = excluded.version, values_data = excluded.values_data`,
		version, valuesData,
	)
}

func upsertRegion(version int64, region, overridesData string) rqlite.Statement {
	return rqlite.S(
		`INSERT INTO caddy_config_region(region, version, overrides_data) VALUES(?, ?, ?)
		 ON CONFLICT(region) DO UPDATE SET version = excluded.version, overrides_data = excluded.overrides_data`,
		region, version, overridesData,
	)
}

func upsertSite(version int64, domain, configData string) rqlite.Statement {
	return rqlite.S(
		`INSERT INTO caddy_config_site(domain, version, enabled, config_data) VALUES(?, ?, 1, ?)
		 ON CONFLICT(domain) DO UPDATE SET version = excluded.version, enabled = 1, config_data = excluded.config_data`,
		domain, version, configData,
	)
}

func setSiteEnabled(version int64, domain string, enabled bool) rqlite.Statement {
	e := 0
	if enabled {
		e = 1
	}
	return rqlite.S(
		`UPDATE caddy_config_site SET version = ?, enabled = ? WHERE domain = ?`,
		version, e, domain,
	)
}

func deleteSite(domain string) rqlite.Statement {
	return rqlite.S(`DELETE FROM caddy_config_site WHERE domain = ?`, domain)
}

// seedMeta ensures the single marker row exists (version 0) so metaCAS has a row
// to match on the first-ever push.
func seedMeta() rqlite.Statement {
	return rqlite.S(`INSERT INTO caddy_config_meta(id, version, hash) VALUES(1, 0, '') ON CONFLICT(id) DO NOTHING`)
}

// metaCAS bumps the marker to (newVersion, newHash) ONLY if its version still
// equals expected. On a stale version the CASE yields id=999, which violates the
// table's CHECK(id=1) → a real SQL error → rqlite rolls back the whole
// transaction (the row upsert/delete included). This is a true atomic
// compare-and-set; verified against rqlite v10.2.0. See DESIGN.md §8.
func metaCAS(expected, newVersion int64, newHash string) rqlite.Statement {
	return rqlite.S(
		`INSERT INTO caddy_config_meta(id, version, hash)
		 SELECT CASE WHEN version = ? THEN 1 ELSE 999 END, ?, ?
		 FROM caddy_config_meta WHERE id = 1
		 ON CONFLICT(id) DO UPDATE SET version = excluded.version, hash = excluded.hash`,
		expected, newVersion, newHash,
	)
}
