package decoyconfig

// DecoyTemplateMeta describes one built-in Canary decoy template in a
// structured form suitable for APIs, wizards, and automated provisioning.
type DecoyTemplateMeta struct {
	Kind            string `json:"kind"`
	Category        string `json:"category"`
	Label           string `json:"label"`
	DefaultFilename string `json:"default_filename"`
	Description     string `json:"description"`
	TokenKind       string `json:"token_kind"`
	SupportsDOCX    bool   `json:"supports_docx"`
}

var builtinDecoyTemplateCatalog = []DecoyTemplateMeta{
	{
		Kind:            KindEnv,
		Category:        "endpoint_token",
		Label:           "Production Environment (.env)",
		DefaultFilename: ".env.production",
		Description:     "Application environment file with database connection and API bearer token placeholders.",
		TokenKind:       "api_token",
		SupportsDOCX:    false,
	},
	{
		Kind:            KindSSHConfig,
		Category:        "endpoint_token",
		Label:           "SSH Client Config & Keypair",
		DefaultFilename: "ssh_config",
		Description:     "OpenSSH bastion client configuration paired with an optional companion Ed25519 private key decoy.",
		TokenKind:       "ssh_key",
		SupportsDOCX:    false,
	},
	{
		Kind:            KindGitCredentials,
		Category:        "endpoint_token",
		Label:           "Git Credentials Store",
		DefaultFilename: ".git-credentials",
		Description:     "Plaintext Git credential helper entry carrying an HTTPS personal access token breadcrumb.",
		TokenKind:       "git_pat",
		SupportsDOCX:    false,
	},
	{
		Kind:            KindDBProfile,
		Category:        "endpoint_token",
		Label:           "Database Connection Profile",
		DefaultFilename: "db_profile.ini",
		Description:     "INI database client profile referencing a synthetic production host, account, and password.",
		TokenKind:       "db_password",
		SupportsDOCX:    true,
	},
	{
		Kind:            KindAWSCredentials,
		Category:        "cloud_cred",
		Label:           "AWS CLI Credentials",
		DefaultFilename: ".aws/credentials",
		Description:     "INI credentials file with default and prod-readonly AWS access key, secret key, region, and endpoint.",
		TokenKind:       "api_token",
		SupportsDOCX:    true,
	},
	{
		Kind:            KindTerraformTFState,
		Category:        "cloud_cred",
		Label:           "Terraform State (v4)",
		DefaultFilename: "terraform.tfstate",
		Description:     "Minimal Terraform state v4 JSON referencing synthetic managed database and API secret outputs.",
		TokenKind:       "db_password",
		SupportsDOCX:    true,
	},
	{
		Kind:            KindKubeconfig,
		Category:        "devops_config",
		Label:           "Kubernetes Kubeconfig",
		DefaultFilename: "kubeconfig.yaml",
		Description:     "Cluster context YAML containing a synthetic API server endpoint and service account bearer token.",
		TokenKind:       "kube_token",
		SupportsDOCX:    false,
	},
	{
		Kind:            KindDockerConfig,
		Category:        "devops_config",
		Label:           "Docker Registry Config",
		DefaultFilename: ".docker/config.json",
		Description:     "Docker CLI auth configuration JSON with base64-encoded credentials for a target canary registry.",
		TokenKind:       "api_token",
		SupportsDOCX:    false,
	},
	{
		Kind:            KindSpringApplicationYML,
		Category:        "devops_config",
		Label:           "Spring Boot Production Config",
		DefaultFilename: "application-prod.yml",
		Description:     "Spring Boot YAML configuration containing datasource, Redis, Nacos, and JWT canary placeholders.",
		TokenKind:       "db_password",
		SupportsDOCX:    false,
	},
	{
		Kind:            KindNPMRC,
		Category:        "devops_config",
		Label:           "npm Private Registry (.npmrc)",
		DefaultFilename: ".npmrc",
		Description:     "npm client configuration granting scoped access to a private registry via a canary _authToken.",
		TokenKind:       "api_token",
		SupportsDOCX:    false,
	},
	{
		Kind:            KindRDPProfile,
		Category:        "breadcrumb",
		Label:           "Remote Desktop Profile (.rdp)",
		DefaultFilename: "corp-jump.rdp",
		Description:     "Windows Remote Desktop connection profile pointing at a monitored internal jump host.",
		TokenKind:       "password",
		SupportsDOCX:    true,
	},
	{
		Kind:            KindShellHistory,
		Category:        "breadcrumb",
		Label:           "Operator Shell History (.bash_history)",
		DefaultFilename: ".bash_history",
		Description:     "Benign ops history entries invoking ssh, mysql, curl, and kubectl against canary hosts and tokens.",
		TokenKind:       "password",
		SupportsDOCX:    false,
	},
}

// DecoyTemplateCatalog returns a copy of all 12 built-in Canary decoy
// template metadata records across endpoint_token, cloud_cred, devops_config,
// and breadcrumb categories.
func DecoyTemplateCatalog() []DecoyTemplateMeta {
	out := make([]DecoyTemplateMeta, len(builtinDecoyTemplateCatalog))
	copy(out, builtinDecoyTemplateCatalog)
	return out
}
