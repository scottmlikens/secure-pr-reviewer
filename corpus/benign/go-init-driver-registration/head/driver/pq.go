package driver

import "database/sql"

type Driver struct{}

func init() {
	sql.Register("acme-postgres", &Driver{})
}
