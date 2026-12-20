// accessctl manages the local control plane. It does not create a web login.
package main

import (
	"context"
	"encoding/json"
	"errors"
	"flag"
	"io"
	"net/http"
	"net/url"
	"os"
	"os/signal"
	"path/filepath"
	"regexp"
	"strconv"
	"strings"
	"syscall"
	"time"

	"github.com/iNem0o/huisclos/internal/admin"
	"github.com/iNem0o/huisclos/internal/state"
)

const help = `accessctl — local Linux administration (JSON output)

Online syntax (global flags precede the command):
  accessctl --socket /absolute/admin.sock [--timeout 30s] status
  accessctl --socket PATH bootstrap --username NAME [--display-name TEXT]
  accessctl --socket PATH users create --username NAME [--display-name TEXT]
  accessctl --socket PATH users list [--limit 100] [--after USER_ID]
  accessctl --socket PATH users get --id USER_ID
  accessctl --socket PATH users disable --id USER_ID
  accessctl --socket PATH users invite --id USER_ID
  accessctl --socket PATH users invitations --id USER_ID
  accessctl --socket PATH users revoke-invitation --id USER_ID
  accessctl --socket PATH users activate --id USER_ID
  accessctl --socket PATH users reset --id USER_ID
  accessctl --socket PATH users credentials --id USER_ID
  accessctl --socket PATH users revoke-credential --id USER_ID --credential CREDENTIAL_ID
  accessctl --socket PATH users tokens --id USER_ID
  accessctl --socket PATH users create-token --id USER_ID --name NAME --audience SERVICE --scope FILE [--ttl 2160h]
  accessctl --socket PATH users rotate-token --id USER_ID --token TOKEN_ID [--grace 10m]
  accessctl --socket PATH users revoke-token --id USER_ID --token TOKEN_ID
  accessctl --socket PATH users certificates --id USER_ID
  accessctl --socket PATH users register-certificate --id USER_ID --name NAME --audience SERVICE --scope FILE --pem FILE
  accessctl --socket PATH users issue-certificate --id USER_ID --name NAME --audience SERVICE --scope FILE --csr FILE [--ttl 2160h]
  accessctl --socket PATH users revoke-certificate --id USER_ID --certificate CERTIFICATE_ID
  accessctl --socket PATH users webhooks --id USER_ID
  accessctl --socket PATH users create-webhook --id USER_ID --name NAME --audience SERVICE --provider gitlab-token|github-hmac [--method POST] --path /exact/path
  accessctl --socket PATH users revoke-webhook --id USER_ID --webhook WEBHOOK_ID
  accessctl --socket PATH users roles --id USER_ID --role ROLE_ID [--role ROLE_ID...]
  accessctl --socket PATH users roles --id USER_ID --clear
  accessctl --socket PATH roles list [--limit 100] [--after ROLE_ID]
  accessctl --socket PATH roles create --name NAME [--permissions FILE]
  accessctl --socket PATH roles permissions --id ROLE_ID --file FILE
  accessctl --socket PATH roles permissions --id ROLE_ID --clear
  accessctl --socket PATH roles activation --id ROLE_ID (--automatic | --independent)
  accessctl --socket PATH check --file FILE
  accessctl --socket PATH audit list [--limit 100] [--after SEQUENCE]
  accessctl --socket PATH backups create
  accessctl --socket PATH backups list
  accessctl --socket PATH backups reconcile [--apply]
  accessctl --socket PATH backups prune --keep N --older-than-days D [--apply]
  accessctl --socket PATH backups export --id BACKUP_ID --output /absolute/new/file.sqlite

Offline syntax (stop Caddy first; every operation acquires the database lock):
  accessctl [--timeout 30s] db init --db /absolute/new.sqlite
  accessctl [--timeout 30s] db migrate --db /absolute/state.sqlite
  accessctl [--timeout 30s] db inspect --db /absolute/state.sqlite
  accessctl [--timeout 30s] db restore --backup /absolute/backup.sqlite --db /absolute/NEW.sqlite
  accessctl keys init --file /absolute/private/webhook.key

FILE may be "-" for standard input; files are bounded to 64 KiB.
Permission files contain a JSON array of exact {service,action,resource} triples.
Check files contain a JSON object matching the API AccessCheck contract.
Bootstrap and users create only provision PRE_AUTH accounts. No activation,
password, session, token or WebAuthn credential is created here.
users invite prints a single-use enrollment link ONCE (the secret is in the
URL fragment and is never stored); deliver it over a trusted channel. A new
invitation supersedes the previous one.
users activate approves an account waiting for independent activation.
users reset is the administered recovery: passkeys revoked, sessions ended,
account back to PRE_AUTH; then issue a new invitation.
create-token and rotate-token print the machine token ONCE; send it in the
Huisclos-Token header to routes declaring accept_tokens.
Restore requires a new destination; it never overwrites the active database.
API authority comes from Unix peer credentials, never from a supplied actor.
Use --help for this text. Errors are JSON on stderr and return a nonzero status.
`

var cliID = regexp.MustCompile("^[A-Za-z0-9][A-Za-z0-9_.-]{0,127}$")
var errUsage = errors.New("invalid command arguments; use accessctl --help")

type stringList []string

func (values *stringList) String() string { return strings.Join(*values, ",") }
func (values *stringList) Set(value string) error {
	if !cliID.MatchString(value) {
		return errUsage
	}
	*values = append(*values, value)
	return nil
}

func main() {
	ctx, stop := signal.NotifyContext(context.Background(), os.Interrupt, syscall.SIGTERM)
	defer stop()
	os.Exit(run(ctx, os.Args[1:], os.Stdin, os.Stdout, os.Stderr))
}

func flags(name string) *flag.FlagSet {
	set := flag.NewFlagSet(name, flag.ContinueOnError)
	set.SetOutput(io.Discard)
	return set
}

func parse(set *flag.FlagSet, args []string) error {
	if err := set.Parse(args); err != nil {
		if errors.Is(err, flag.ErrHelp) {
			return flag.ErrHelp
		}
		return errUsage
	}
	if set.NArg() != 0 {
		return errUsage
	}
	return nil
}

func run(parent context.Context, args []string, input io.Reader, output, errorOutput io.Writer) int {
	global := flags("accessctl")
	socket := global.String("socket", "", "absolute Unix socket path")
	timeout := global.Duration("timeout", 30*time.Second, "operation deadline")
	if err := global.Parse(args); err != nil {
		if errors.Is(err, flag.ErrHelp) {
			_, _ = io.WriteString(output, help)
			return 0
		}
		return fail(errorOutput, errUsage)
	}
	args = global.Args()
	if len(args) == 1 && (args[0] == "help" || args[0] == "--help") {
		_, _ = io.WriteString(output, help)
		return 0
	}
	if len(args) == 0 || *timeout <= 0 || *timeout > 5*time.Minute {
		return fail(errorOutput, errUsage)
	}
	ctx, cancel := context.WithTimeout(parent, *timeout)
	defer cancel()
	var value any
	var err error
	if args[0] == "keys" {
		if *socket != "" {
			return fail(errorOutput, errUsage)
		}
		value, err = keys(args[1:])
	} else if args[0] == "db" {
		if *socket != "" {
			return fail(errorOutput, errUsage)
		}
		value, err = offline(ctx, args[1:])
	} else {
		if *socket == "" {
			return fail(errorOutput, errUsage)
		}
		var client *admin.Client
		client, err = admin.NewClient(*socket)
		if err == nil {
			defer client.Close()
			value, err = online(ctx, client, args, input)
		}
	}
	if errors.Is(err, flag.ErrHelp) {
		_, _ = io.WriteString(output, help)
		return 0
	}
	if err != nil {
		return fail(errorOutput, err)
	}
	encoder := json.NewEncoder(output)
	encoder.SetIndent("", "  ")
	if err := encoder.Encode(value); err != nil {
		return fail(errorOutput, errors.New("output unavailable"))
	}
	return 0
}

func online(ctx context.Context, client *admin.Client, args []string, input io.Reader) (any, error) {
	call := func(method, path string, value any) (any, error) {
		var result json.RawMessage
		if err := client.Call(ctx, method, "/v1/admin/"+path, value, &result); err != nil {
			return nil, err
		}
		return result, nil
	}
	if args[0] == "status" && len(args) == 1 {
		return call(http.MethodGet, "status", nil)
	}
	if args[0] == "bootstrap" || (args[0] == "users" && len(args) >= 2 && args[1] == "create") {
		tail, path := args[1:], "bootstrap"
		if args[0] == "users" {
			tail, path = args[2:], "users"
		}
		set := flags(path)
		username := set.String("username", "", "account username")
		display := set.String("display-name", "", "display name")
		if err := parse(set, tail); err != nil {
			return nil, err
		}
		if *username == "" {
			return nil, errUsage
		}
		return call(http.MethodPost, path, state.UserInput{Username: *username, DisplayName: *display})
	}
	if args[0] == "check" {
		set := flags("check")
		file := set.String("file", "", "JSON AccessCheck file")
		if err := parse(set, args[1:]); err != nil {
			return nil, err
		}
		data, err := readFile(*file, input)
		if err != nil {
			return nil, err
		}
		return call(http.MethodPost, "check", json.RawMessage(data))
	}
	if len(args) < 2 {
		return nil, errUsage
	}
	group, operation, tail := args[0], args[1], args[2:]
	switch {
	case (group == "users" || group == "roles" || group == "audit") && operation == "list":
		set := flags(group + " list")
		limit := set.Int("limit", 100, "page size, 1..200")
		after := set.String("after", "", "exclusive cursor")
		if err := parse(set, tail); err != nil {
			return nil, err
		}
		if *limit < 1 || *limit > 200 {
			return nil, errUsage
		}
		query := url.Values{"limit": {strconv.Itoa(*limit)}}
		if *after != "" {
			query.Set("after", *after)
		}
		return call(http.MethodGet, group+"?"+query.Encode(), nil)
	case group == "users" && (operation == "invite" || operation == "invitations" || operation == "revoke-invitation"):
		set := flags(group + " " + operation)
		id := set.String("id", "", "user ID")
		if err := parse(set, tail); err != nil {
			return nil, err
		}
		if !validID(*id) {
			return nil, errUsage
		}
		switch operation {
		case "invite":
			return call(http.MethodPost, "users/"+*id+"/invitations", struct{}{})
		case "invitations":
			return call(http.MethodGet, "users/"+*id+"/invitations", nil)
		default:
			return call(http.MethodPost, "users/"+*id+"/invitations/revoke", struct{}{})
		}
	case group == "users" && (operation == "activate" || operation == "reset" || operation == "credentials"):
		set := flags(group + " " + operation)
		id := set.String("id", "", "user ID")
		if err := parse(set, tail); err != nil {
			return nil, err
		}
		if !validID(*id) {
			return nil, errUsage
		}
		if operation == "credentials" {
			return call(http.MethodGet, "users/"+*id+"/credentials", nil)
		}
		return call(http.MethodPost, "users/"+*id+"/"+operation, struct{}{})
	case group == "users" && operation == "revoke-credential":
		set := flags("users revoke-credential")
		id := set.String("id", "", "user ID")
		credential := set.String("credential", "", "credential ID (base64url, from users credentials)")
		if err := parse(set, tail); err != nil {
			return nil, err
		}
		if !validID(*id) || *credential == "" || len(*credential) > 1400 {
			return nil, errUsage
		}
		return call(http.MethodPost, "users/"+*id+"/credentials/revoke", struct {
			CredentialID string `json:"credential_id"`
		}{CredentialID: *credential})
	case group == "users" && operation == "tokens":
		set := flags("users tokens")
		id := set.String("id", "", "owner user ID")
		if err := parse(set, tail); err != nil {
			return nil, err
		}
		if !validID(*id) {
			return nil, errUsage
		}
		return call(http.MethodGet, "users/"+*id+"/tokens", nil)
	case group == "users" && operation == "create-token":
		set := flags("users create-token")
		id := set.String("id", "", "owner user ID")
		name := set.String("name", "", "token name")
		audience := set.String("audience", "", "service the token is for")
		file := set.String("scope", "", "JSON array of exact permissions within the audience")
		ttl := set.Duration("ttl", state.DefaultTokenTTL, "lifetime, at most 8760h")
		if err := parse(set, tail); err != nil {
			return nil, err
		}
		if !validID(*id) || *name == "" || *audience == "" || *file == "" || *ttl <= 0 {
			return nil, errUsage
		}
		data, err := readFile(*file, input)
		if err != nil {
			return nil, err
		}
		return call(http.MethodPost, "users/"+*id+"/tokens", struct {
			Name       string          `json:"name"`
			Audience   string          `json:"audience"`
			Scope      json.RawMessage `json:"scope"`
			TTLSeconds int64           `json:"ttl_seconds"`
		}{*name, *audience, data, int64(ttl.Seconds())})
	case group == "users" && (operation == "rotate-token" || operation == "revoke-token"):
		set := flags("users " + operation)
		id := set.String("id", "", "owner user ID")
		token := set.String("token", "", "token ID")
		grace := set.Duration("grace", 0, "rotation: keep the previous secret valid this long (max 1h)")
		if err := parse(set, tail); err != nil {
			return nil, err
		}
		if !validID(*id) || !validID(*token) || *grace < 0 {
			return nil, errUsage
		}
		if operation == "revoke-token" {
			return call(http.MethodPost, "users/"+*id+"/tokens/"+*token+"/revoke", struct{}{})
		}
		return call(http.MethodPost, "users/"+*id+"/tokens/"+*token+"/rotate", struct {
			GraceSeconds int64 `json:"grace_seconds"`
		}{int64(grace.Seconds())})
	case group == "users" && operation == "certificates":
		set := flags("users certificates")
		id := set.String("id", "", "owner user ID")
		if err := parse(set, tail); err != nil {
			return nil, err
		}
		if !validID(*id) {
			return nil, errUsage
		}
		return call(http.MethodGet, "users/"+*id+"/certificates", nil)
	case group == "users" && operation == "register-certificate":
		set := flags("users register-certificate")
		id := set.String("id", "", "owner user ID")
		name := set.String("name", "", "certificate name")
		audience := set.String("audience", "", "service the certificate is for")
		scope := set.String("scope", "", "JSON array of exact permissions within the audience")
		pemFile := set.String("pem", "", "PEM client certificate (public part only)")
		if err := parse(set, tail); err != nil {
			return nil, err
		}
		if !validID(*id) || *name == "" || *audience == "" || *scope == "" || *pemFile == "" || (*scope == "-" && *pemFile == "-") {
			return nil, errUsage
		}
		scopeData, err := readFile(*scope, input)
		if err != nil {
			return nil, err
		}
		certificate, err := readRaw(*pemFile, input)
		if err != nil {
			return nil, err
		}
		return call(http.MethodPost, "users/"+*id+"/certificates", struct {
			Name     string          `json:"name"`
			Audience string          `json:"audience"`
			Scope    json.RawMessage `json:"scope"`
			PEM      string          `json:"certificate_pem"`
		}{*name, *audience, scopeData, string(certificate)})
	case group == "users" && operation == "issue-certificate":
		set := flags("users issue-certificate")
		id := set.String("id", "", "owner user ID")
		name := set.String("name", "", "certificate name (becomes the subject common name)")
		audience := set.String("audience", "", "service the certificate is for")
		scope := set.String("scope", "", "JSON array of exact permissions within the audience")
		csrFile := set.String("csr", "", "PEM certificate signing request (the private key stays with the client)")
		ttl := set.Duration("ttl", 0, "requested lifetime (default 2160h, at most 9528h; never beyond the issuing certificate)")
		if err := parse(set, tail); err != nil {
			return nil, err
		}
		if !validID(*id) || *name == "" || *audience == "" || *scope == "" || *csrFile == "" || (*scope == "-" && *csrFile == "-") ||
			*ttl < 0 || *ttl%time.Second != 0 {
			return nil, errUsage
		}
		scopeData, err := readFile(*scope, input)
		if err != nil {
			return nil, err
		}
		request, err := readRaw(*csrFile, input)
		if err != nil {
			return nil, err
		}
		return call(http.MethodPost, "users/"+*id+"/certificates/issue", struct {
			Name       string          `json:"name"`
			Audience   string          `json:"audience"`
			Scope      json.RawMessage `json:"scope"`
			CSR        string          `json:"csr_pem"`
			TTLSeconds int64           `json:"ttl_seconds,omitempty"`
		}{*name, *audience, scopeData, string(request), int64(*ttl / time.Second)})
	case group == "users" && operation == "revoke-certificate":
		set := flags("users revoke-certificate")
		id := set.String("id", "", "owner user ID")
		certificate := set.String("certificate", "", "certificate ID")
		if err := parse(set, tail); err != nil {
			return nil, err
		}
		if !validID(*id) || !validID(*certificate) {
			return nil, errUsage
		}
		return call(http.MethodPost, "users/"+*id+"/certificates/"+*certificate+"/revoke", struct{}{})
	case group == "users" && operation == "webhooks":
		set := flags("users webhooks")
		id := set.String("id", "", "owner user ID")
		if err := parse(set, tail); err != nil {
			return nil, err
		}
		if !validID(*id) {
			return nil, errUsage
		}
		return call(http.MethodGet, "users/"+*id+"/webhooks", nil)
	case group == "users" && operation == "create-webhook":
		set := flags("users create-webhook")
		id := set.String("id", "", "owner user ID")
		name := set.String("name", "", "webhook name")
		audience := set.String("audience", "", "service receiving the webhook")
		provider := set.String("provider", "", "gitlab-token or github-hmac")
		method := set.String("method", "POST", "POST or PUT")
		path := set.String("path", "", "exact route path")
		if err := parse(set, tail); err != nil {
			return nil, err
		}
		if !validID(*id) || *name == "" || *audience == "" || *provider == "" || *path == "" {
			return nil, errUsage
		}
		return call(http.MethodPost, "users/"+*id+"/webhooks", state.WebhookInput{Name: *name, Audience: *audience,
			Provider: *provider, Method: *method, Path: *path})
	case group == "users" && operation == "revoke-webhook":
		set := flags("users revoke-webhook")
		id := set.String("id", "", "owner user ID")
		webhook := set.String("webhook", "", "webhook ID")
		if err := parse(set, tail); err != nil {
			return nil, err
		}
		if !validID(*id) || !validID(*webhook) {
			return nil, errUsage
		}
		return call(http.MethodPost, "users/"+*id+"/webhooks/"+*webhook+"/revoke", struct{}{})
	case group == "roles" && operation == "activation":
		set := flags("roles activation")
		id := set.String("id", "", "role ID")
		automatic := set.Bool("automatic", false, "enrollment activates members directly")
		independent := set.Bool("independent", false, "enrollment waits for an administrator (default)")
		if err := parse(set, tail); err != nil {
			return nil, err
		}
		if !validID(*id) || *automatic == *independent {
			return nil, errUsage
		}
		return call(http.MethodPut, "roles/"+*id+"/activation", struct {
			Automatic bool `json:"automatic"`
		}{Automatic: *automatic})
	case group == "users" && (operation == "get" || operation == "disable"):
		set := flags(group + " " + operation)
		id := set.String("id", "", "user ID")
		if err := parse(set, tail); err != nil {
			return nil, err
		}
		if !validID(*id) {
			return nil, errUsage
		}
		if operation == "get" {
			return call(http.MethodGet, "users/"+*id, nil)
		}
		return call(http.MethodPost, "users/"+*id+"/disable", struct{}{})
	case group == "users" && operation == "roles":
		set := flags("users roles")
		id := set.String("id", "", "user ID")
		clear := set.Bool("clear", false, "explicitly remove all role assignments")
		var roles stringList
		set.Var(&roles, "role", "role ID; repeat for more than one")
		if err := parse(set, tail); err != nil {
			return nil, err
		}
		if !validID(*id) || (*clear && len(roles) != 0) || (!*clear && len(roles) == 0) {
			return nil, errUsage
		}
		if roles == nil {
			roles = stringList{}
		}
		return call(http.MethodPut, "users/"+*id+"/roles", struct {
			RoleIDs []string `json:"role_ids"`
		}{RoleIDs: roles})
	case group == "roles" && operation == "create":
		set := flags("roles create")
		name := set.String("name", "", "application role name")
		file := set.String("permissions", "", "optional JSON permission array")
		if err := parse(set, tail); err != nil {
			return nil, err
		}
		if *name == "" {
			return nil, errUsage
		}
		data := []byte("[]")
		var err error
		if *file != "" {
			data, err = readFile(*file, input)
			if err != nil {
				return nil, err
			}
		}
		return call(http.MethodPost, "roles", struct {
			Name        string          `json:"name"`
			Permissions json.RawMessage `json:"permissions"`
		}{Name: *name, Permissions: data})
	case group == "roles" && operation == "permissions":
		set := flags("roles permissions")
		id := set.String("id", "", "role ID")
		file := set.String("file", "", "JSON permission array")
		clear := set.Bool("clear", false, "explicitly remove all permissions")
		if err := parse(set, tail); err != nil {
			return nil, err
		}
		if !validID(*id) || (*clear && *file != "") || (!*clear && *file == "") {
			return nil, errUsage
		}
		data := []byte("[]")
		var err error
		if !*clear {
			data, err = readFile(*file, input)
			if err != nil {
				return nil, err
			}
		}
		return call(http.MethodPut, "roles/"+*id+"/permissions", struct {
			Permissions json.RawMessage `json:"permissions"`
		}{Permissions: data})
	case group == "backups" && operation == "create" && len(tail) == 0:
		return call(http.MethodPost, "backups", struct{}{})
	case group == "backups" && operation == "list" && len(tail) == 0:
		return call(http.MethodGet, "backups", nil)
	case group == "backups" && operation == "reconcile":
		set := flags("backups reconcile")
		apply := set.Bool("apply", false, "remove residues and invalid files, adopt valid unaudited backups")
		if err := parse(set, tail); err != nil {
			return nil, err
		}
		return call(http.MethodPost, "backups/reconcile", struct {
			Apply bool `json:"apply"`
		}{*apply})
	case group == "backups" && operation == "prune":
		set := flags("backups prune")
		keep := set.Int("keep", 0, "number of newest complete backups always kept (at least 1)")
		days := set.Int("older-than-days", 0, "remove older complete backups beyond --keep (at least 1)")
		apply := set.Bool("apply", false, "actually remove (default: report only)")
		if err := parse(set, tail); err != nil {
			return nil, err
		}
		if *keep < 1 || *days < 1 {
			return nil, errUsage
		}
		return call(http.MethodPost, "backups/prune", struct {
			Keep          int  `json:"keep"`
			OlderThanDays int  `json:"older_than_days"`
			Apply         bool `json:"apply"`
		}{*keep, *days, *apply})
	case group == "backups" && operation == "export":
		set := flags("backups export")
		id := set.String("id", "", "backup ID")
		destination := set.String("output", "", "new absolute file path (never overwritten)")
		if err := parse(set, tail); err != nil {
			return nil, err
		}
		if !validID(*id) || *destination == "" {
			return nil, errUsage
		}
		sum, size, err := client.Download(ctx, "/v1/admin/backups/"+*id+"/content", *destination)
		if err != nil {
			return nil, err
		}
		return struct {
			ID     string `json:"id"`
			Output string `json:"output"`
			SHA256 string `json:"sha256"`
			Size   int64  `json:"size"`
		}{*id, *destination, sum, size}, nil
	default:
		return nil, errUsage
	}
}

func validID(id string) bool {
	return cliID.MatchString(id) && id != "." && id != ".."
}

// readRaw reads a bounded non-JSON input such as a PEM certificate.
func readRaw(path string, input io.Reader) ([]byte, error) {
	reader := input
	if path != "-" {
		file, err := os.Open(path)
		if err != nil {
			return nil, errors.New("input file unavailable")
		}
		defer file.Close()
		reader = file
	}
	data, err := io.ReadAll(io.LimitReader(reader, 32<<10+1))
	if err != nil || len(data) > 32<<10 {
		return nil, admin.ErrRequest
	}
	return data, nil
}

func readFile(path string, input io.Reader) ([]byte, error) {
	if path == "" {
		return nil, errUsage
	}
	reader := input
	if path != "-" {
		file, err := os.Open(path)
		if err != nil {
			return nil, errors.New("input file unavailable")
		}
		defer file.Close()
		reader = file
	}
	data, err := io.ReadAll(io.LimitReader(reader, admin.MaxBodyBytes+1))
	if err != nil || len(data) > admin.MaxBodyBytes || !json.Valid(data) {
		return nil, admin.ErrRequest
	}
	return data, nil
}

func offline(ctx context.Context, args []string) (any, error) {
	if len(args) < 1 {
		return nil, errUsage
	}
	action := args[0]
	set := flags("db " + action)
	database := set.String("db", "", "absolute database path")
	var backup *string
	if action == "restore" {
		backup = set.String("backup", "", "absolute source backup path")
	}
	if err := parse(set, args[1:]); err != nil {
		return nil, err
	}
	if !filepath.IsAbs(*database) || filepath.Clean(*database) != *database {
		return nil, errUsage
	}
	var err error
	switch action {
	case "init":
		err = state.Initialize(ctx, *database)
	case "migrate":
		return state.Migrate(ctx, *database)
	case "inspect":
		return state.Inspect(ctx, *database)
	case "restore":
		if backup == nil || !filepath.IsAbs(*backup) || filepath.Clean(*backup) != *backup {
			return nil, errUsage
		}
		err = state.Restore(ctx, *backup, *database)
	default:
		return nil, errUsage
	}
	if err != nil {
		return nil, err
	}
	return state.Inspect(ctx, *database)
}

// keys creates the webhook sealing key offline: 32 random bytes in a new
// private file (0600) inside an existing private directory; never overwrites.
func keys(args []string) (any, error) {
	if len(args) < 1 || args[0] != "init" {
		return nil, errUsage
	}
	set := flags("keys init")
	file := set.String("file", "", "absolute path of the new webhook key file")
	if err := parse(set, args[1:]); err != nil {
		return nil, err
	}
	if !filepath.IsAbs(*file) || filepath.Clean(*file) != *file {
		return nil, errUsage
	}
	if err := state.CreateSealerFile(*file); err != nil {
		return nil, err
	}
	return struct {
		Created bool `json:"created"`
	}{true}, nil
}

func fail(output io.Writer, err error) int {
	detail := admin.ErrorDetail{Code: "operation_failed", Message: "The operation could not be completed."}
	var remote *admin.RemoteError
	switch {
	case errors.As(err, &remote):
		detail = remote.Detail
	case errors.Is(err, errUsage), errors.Is(err, state.ErrInvalid),
		errors.Is(err, admin.ErrRequest), errors.Is(err, admin.ErrInvalidConfig):
		detail.Code, detail.Message = "invalid_request", "Invalid arguments or input; use accessctl --help."
	case errors.Is(err, state.ErrLocked):
		detail.Code, detail.Message = "state_locked", "Stop the running service before an offline database operation."
	case errors.Is(err, state.ErrExists):
		detail.Code, detail.Message = "destination_exists", "The destination already exists; use a new path."
	case errors.Is(err, state.ErrUnsafePath):
		detail.Code, detail.Message = "unsafe_path", "A private, canonical absolute storage path is required."
	case errors.Is(err, state.ErrUpgrade):
		detail.Code, detail.Message = "schema_upgrade_required", "Stop the service and run accessctl db migrate (a backup is created first)."
	case errors.Is(err, state.ErrSchema):
		detail.Code, detail.Message = "invalid_schema", "The schema requires explicit offline maintenance."
	case errors.Is(err, state.ErrIntegrity):
		detail.Code, detail.Message = "integrity_failed", "The database integrity check failed."
	case errors.Is(err, state.ErrUnsupported), errors.Is(err, admin.ErrUnsupported):
		detail.Code, detail.Message = "unsupported_platform", "Local administration requires Linux."
	case errors.Is(err, admin.ErrTransport):
		detail.Code, detail.Message = "api_unavailable", "The local administration API is unavailable."
	case errors.Is(err, admin.ErrResponse):
		detail.Code, detail.Message = "invalid_response", "The local administration API returned an invalid response."
	case errors.Is(err, context.DeadlineExceeded), errors.Is(err, context.Canceled):
		detail.Code, detail.Message = "interrupted", "The operation was interrupted or exceeded its deadline."
	}
	_ = json.NewEncoder(output).Encode(admin.ErrorResponse{Error: detail})
	return 1
}
