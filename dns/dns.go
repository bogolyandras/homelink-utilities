package dns

type Storage interface {
	AddEntry(key string, value string) error
}
