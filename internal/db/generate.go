// Package db holds the query builder that Jet generates from migrations/.
package db

//go:generate sh -c "go tool dbmate --url $SYN_TEST_POSTGRES_URL --migrations-dir ../../migrations --no-dump-schema up && go tool jet -dsn=$SYN_TEST_POSTGRES_URL -schema=public -ignore-tables=schema_migrations,schema_version -path=."
