package stackstate

import "strings"

// Account represents the colon-delimited row written by ctl. Consumers choose
// whether to tolerate incomplete rows or reject the entire registry.
type Account struct {
	Name       string
	Login      string
	Password   string
	Status     string
	Routes     string
	FieldCount int
}

func ParseAccount(row string) Account {
	fields := strings.Split(row, ":")
	account := Account{FieldCount: len(fields)}
	if len(fields) >= 3 {
		account.Name, account.Login, account.Password = fields[0], fields[1], fields[2]
	}
	if len(fields) >= 4 {
		account.Status = fields[3]
	}
	if len(fields) == 7 {
		account.Routes = fields[6]
	}
	return account
}
