package src

import "database/sql"

type OpenvpnUser struct {
	Database *sql.DB
	// SpoolDir is where a login that may not write the database leaves its re-hash (see rehash_spool.go); "" = none.
	SpoolDir string
	// ReportDir is where a login whose re-hash failed and left nothing else records that (see rehash_report.go); "" = no
	// report is written and none is cleared. Only the `auth` command sets it, from --rehash-report-dir.
	ReportDir string
}

type Migration struct {
	id   int64
	name string
	sql  string
}

type User struct {
	id            int64
	name          string
	password      string
	revoked       bool
	deleted       bool
	secret        string
	appConfigured bool
}
