package config

type Config struct {
	Subjects   map[string]SubjectConfig    `toml:"subjects"`
	Identities map[string]IdentitiesConfig `toml:"identities"`
}

type SubjectConfig struct {
	Organization string `toml:"organization"`
	Country      string `toml:"country"`
}

type IdentitiesConfig struct {
	CommonName              string   `toml:"common_name"`
	SubjectAlternativeNames []string `toml:"subject_alternative_names"`
	OutputDir               string   `toml:"output_dir"`
	SignedBy                string   `toml:"signed_by"`
}
