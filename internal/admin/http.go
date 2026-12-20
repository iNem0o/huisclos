package admin

import (
	"context"
	"errors"
	"fmt"
	"io"
	"net/http"
	"net/url"
	"regexp"
	"strconv"
	"strings"
	"time"

	"github.com/iNem0o/huisclos/internal/clientca"
	"github.com/iNem0o/huisclos/internal/state"
)

type ErrorDetail struct {
	Code      string `json:"code"`
	Message   string `json:"message"`
	RequestID string `json:"request_id,omitempty"`
}

type ErrorResponse struct {
	Error ErrorDetail `json:"error"`
}

type userRolesInput struct {
	RoleIDs *[]string `json:"role_ids"`
}

type permissionsInput struct {
	Permissions *[]state.Permission `json:"permissions"`
}

type auditView struct {
	state.AuditEvent
	Actor string `json:"actor"`
}

var identifier = regexp.MustCompile("^[A-Za-z0-9][A-Za-z0-9_.-]{0,127}$")

func (s *Server) serveHTTP(w http.ResponseWriter, r *http.Request) {
	operationCtx, cancel := context.WithTimeout(r.Context(), 10*time.Second)
	defer cancel()
	r = r.WithContext(operationCtx)
	requestID := fmt.Sprintf("local-%016x", s.requests.Add(1))
	w.Header().Set("X-Request-ID", requestID)
	w.Header().Set("Cache-Control", "no-store")
	w.Header().Set("X-Content-Type-Options", "nosniff")
	fail := func(status int, code, message string) {
		writeJSON(w, status, ErrorResponse{Error: ErrorDetail{
			Code: code, Message: message, RequestID: requestID,
		}})
	}
	defer func() {
		if recover() != nil {
			fail(http.StatusInternalServerError, "internal_error", "The operation could not be completed.")
		}
	}()
	peer, ok := r.Context().Value(peerKey{}).(peerIdentity)
	if !ok || !peer.valid || (peer.uid != s.euid && peer.uid != 0) {
		fail(http.StatusForbidden, "local_peer_required", "An authorized local operating-system peer is required.")
		return
	}
	if r.Host != Host {
		fail(http.StatusBadRequest, "invalid_host", "The administration Host is invalid.")
		return
	}
	if _, present := r.Header["Origin"]; present {
		fail(http.StatusForbidden, "origin_forbidden", "Browser-origin requests are not permitted.")
		return
	}
	if r.URL.IsAbs() || r.URL.RawPath != "" || r.URL.EscapedPath() != r.URL.Path ||
		!strings.HasPrefix(r.URL.Path, "/v1/admin/") || strings.Contains(r.URL.Path, "//") {
		fail(http.StatusNotFound, "not_found", "The requested endpoint does not exist.")
		return
	}
	for _, segment := range strings.Split(r.URL.Path, "/") {
		if segment == "." || segment == ".." {
			fail(http.StatusBadRequest, "invalid_request", "The request is invalid.")
			return
		}
	}
	if r.Method == http.MethodGet &&
		(r.ContentLength != 0 || len(r.TransferEncoding) != 0 || len(r.Trailer) != 0) {
		fail(http.StatusBadRequest, "invalid_request", "GET requests must not contain a body.")
		return
	}
	parts := strings.Split(strings.TrimPrefix(r.URL.Path, "/v1/admin/"), "/")
	for _, part := range parts {
		if !identifier.MatchString(part) {
			fail(http.StatusNotFound, "not_found", "The requested endpoint does not exist.")
			return
		}
	}
	method := func(allowed ...string) bool {
		for _, expected := range allowed {
			if r.Method == expected {
				return true
			}
		}
		w.Header().Set("Allow", strings.Join(allowed, ", "))
		fail(http.StatusMethodNotAllowed, "method_not_allowed", "The method is not permitted.")
		return false
	}
	noQuery := func() bool {
		if r.URL.RawQuery != "" || r.URL.ForceQuery {
			fail(http.StatusBadRequest, "invalid_request", "Query parameters are not permitted here.")
			return false
		}
		return true
	}
	decode := func(target any) bool {
		if !noQuery() {
			return false
		}
		status, err := decodeRequest(w, r, target)
		if err != nil {
			code := "invalid_json"
			if status == http.StatusRequestEntityTooLarge {
				code = "body_too_large"
			} else if status == http.StatusUnsupportedMediaType {
				code = "unsupported_media_type"
			}
			fail(status, code, "A bounded, unambiguous application/json object is required.")
			return false
		}
		return true
	}
	reply := func(status int, value any, err error) {
		if err != nil {
			codeStatus, code, message := stateError(err)
			fail(codeStatus, code, message)
			return
		}
		writeJSON(w, status, value)
	}
	ctx, actor := r.Context(), state.Actor{UID: peer.uid}

	switch {
	case len(parts) == 1 && parts[0] == "status":
		if !method(http.MethodGet) || !noQuery() {
			return
		}
		value, err := s.store.Info(ctx)
		reply(http.StatusOK, value, err)
	case len(parts) == 1 && parts[0] == "bootstrap":
		if !method(http.MethodPost) {
			return
		}
		var input state.UserInput
		if !decode(&input) {
			return
		}
		value, err := s.store.Bootstrap(ctx, actor, input)
		reply(http.StatusCreated, value, err)
	case len(parts) == 1 && parts[0] == "users":
		if !method(http.MethodGet, http.MethodPost) {
			return
		}
		if r.Method == http.MethodPost {
			var input state.UserInput
			if !decode(&input) {
				return
			}
			value, err := s.store.CreateUser(ctx, actor, input)
			reply(http.StatusCreated, value, err)
			return
		}
		limit, after, err := pageQuery(r.URL)
		if err != nil || (after != "" && !identifier.MatchString(after)) {
			fail(http.StatusBadRequest, "invalid_request", "The pagination parameters are invalid.")
			return
		}
		users, err := s.store.ListUsers(ctx, limit, after)
		selected := len(users)
		if err == nil {
			users, err = boundedPage(users)
		}
		if users == nil {
			users = []state.User{}
		}
		value := struct {
			Items     []state.User `json:"items"`
			NextAfter string       `json:"next_after,omitempty"`
		}{Items: users}
		if len(users) > 0 && (selected == limit || len(users) < selected) {
			value.NextAfter = users[len(users)-1].ID
		}
		reply(http.StatusOK, value, err)
	case len(parts) == 2 && parts[0] == "users":
		if !method(http.MethodGet) || !noQuery() {
			return
		}
		value, err := s.store.GetUser(ctx, parts[1])
		reply(http.StatusOK, value, err)
	case len(parts) == 3 && parts[0] == "users" && parts[2] == "disable":
		if !method(http.MethodPost) {
			return
		}
		if !decode(&struct{}{}) {
			return
		}
		value, err := s.store.DisableUser(ctx, actor, parts[1])
		reply(http.StatusOK, value, err)
	case len(parts) == 3 && parts[0] == "users" && parts[2] == "roles":
		if !method(http.MethodPut) {
			return
		}
		var input userRolesInput
		if !decode(&input) {
			return
		}
		if input.RoleIDs == nil {
			fail(http.StatusBadRequest, "invalid_request", "An explicit role_ids array is required.")
			return
		}
		value, err := s.store.SetUserRoles(ctx, actor, parts[1], *input.RoleIDs)
		reply(http.StatusOK, value, err)
	case len(parts) == 3 && parts[0] == "users" && parts[2] == "invitations":
		if !method(http.MethodGet, http.MethodPost) {
			return
		}
		if r.Method == http.MethodGet {
			if !noQuery() {
				return
			}
			items, err := s.store.ListInvitations(ctx, parts[1])
			if items == nil {
				items = []state.Invitation{}
			}
			reply(http.StatusOK, struct {
				Items []state.Invitation `json:"items"`
			}{Items: items}, err)
			return
		}
		if !decode(&struct{}{}) {
			return
		}
		if s.cfg.Portal == nil {
			fail(http.StatusConflict, "portal_unconfigured", "Configure rp_id, rp_display_name and rp_origins before issuing invitations.")
			return
		}
		invitation, secret, err := s.store.CreateInvitation(ctx, actor, parts[1], s.cfg.Portal.InvitationTTL)
		value := struct {
			Invitation state.Invitation `json:"invitation"`
			Link       string           `json:"link"`
		}{Invitation: invitation}
		if err == nil {
			value.Link = s.cfg.Portal.EnrollmentLink(secret)
		}
		reply(http.StatusCreated, value, err)
	case len(parts) == 3 && parts[0] == "users" && (parts[2] == "activate" || parts[2] == "reset"):
		if !method(http.MethodPost) || !decode(&struct{}{}) {
			return
		}
		if parts[2] == "activate" {
			value, err := s.store.ActivateUser(ctx, actor, parts[1])
			reply(http.StatusOK, value, err)
			return
		}
		value, err := s.store.ResetUser(ctx, actor, parts[1])
		reply(http.StatusOK, value, err)
	case len(parts) == 3 && parts[0] == "users" && parts[2] == "credentials":
		if !method(http.MethodGet) || !noQuery() {
			return
		}
		items, err := s.store.ListCredentials(ctx, parts[1])
		reply(http.StatusOK, struct {
			Items []state.CredentialInfo `json:"items"`
		}{Items: items}, err)
	case len(parts) == 4 && parts[0] == "users" && parts[2] == "credentials" && parts[3] == "revoke":
		if !method(http.MethodPost) {
			return
		}
		var input struct {
			CredentialID string `json:"credential_id"`
		}
		if !decode(&input) {
			return
		}
		id, err := state.DecodeCredentialID(input.CredentialID)
		if err == nil {
			err = s.store.RevokeCredential(ctx, actor, parts[1], id, false)
		}
		reply(http.StatusOK, struct {
			Revoked bool `json:"revoked"`
		}{Revoked: err == nil}, err)
	case len(parts) == 3 && parts[0] == "users" && parts[2] == "tokens":
		if !method(http.MethodGet, http.MethodPost) {
			return
		}
		if r.Method == http.MethodGet {
			if !noQuery() {
				return
			}
			items, err := s.store.ListTokens(ctx, parts[1])
			reply(http.StatusOK, struct {
				Items []state.TokenInfo `json:"items"`
			}{Items: items}, err)
			return
		}
		var input struct {
			Name       string             `json:"name"`
			Audience   string             `json:"audience"`
			Scope      []state.Permission `json:"scope"`
			TTLSeconds int64              `json:"ttl_seconds"`
		}
		if !decode(&input) {
			return
		}
		ttl := state.DefaultTokenTTL
		if input.TTLSeconds != 0 {
			ttl = time.Duration(input.TTLSeconds) * time.Second
		}
		info, token, err := s.store.CreateToken(ctx, actor, parts[1], state.TokenInput{Name: input.Name, Audience: input.Audience, Scope: input.Scope, TTL: ttl})
		reply(http.StatusCreated, struct {
			Token state.TokenInfo `json:"token"`
			// Secret is shown once; it is never stored or listed again.
			Secret string `json:"secret"`
		}{Token: info, Secret: token}, err)
	case len(parts) == 5 && parts[0] == "users" && parts[2] == "tokens" && (parts[4] == "rotate" || parts[4] == "revoke"):
		if !method(http.MethodPost) {
			return
		}
		if parts[4] == "revoke" {
			if !decode(&struct{}{}) {
				return
			}
			err := s.store.RevokeToken(ctx, actor, parts[1], parts[3])
			reply(http.StatusOK, struct {
				Revoked bool `json:"revoked"`
			}{Revoked: err == nil}, err)
			return
		}
		var input struct {
			GraceSeconds int64 `json:"grace_seconds"`
		}
		if !decode(&input) {
			return
		}
		info, token, err := s.store.RotateToken(ctx, actor, parts[1], parts[3], time.Duration(input.GraceSeconds)*time.Second)
		reply(http.StatusOK, struct {
			Token  state.TokenInfo `json:"token"`
			Secret string          `json:"secret"`
		}{Token: info, Secret: token}, err)
	case len(parts) == 3 && parts[0] == "users" && parts[2] == "certificates":
		if !method(http.MethodGet, http.MethodPost) {
			return
		}
		if r.Method == http.MethodGet {
			if !noQuery() {
				return
			}
			items, err := s.store.ListCertificates(ctx, parts[1])
			reply(http.StatusOK, struct {
				Items []state.CertificateInfo `json:"items"`
			}{Items: items}, err)
			return
		}
		var input state.CertificateInput
		if !decode(&input) {
			return
		}
		value, err := s.store.RegisterCertificate(ctx, actor, parts[1], input)
		reply(http.StatusCreated, value, err)
	case len(parts) == 4 && parts[0] == "users" && parts[2] == "certificates" && parts[3] == "issue":
		if !method(http.MethodPost) {
			return
		}
		var input struct {
			Name       string             `json:"name"`
			Audience   string             `json:"audience"`
			Scope      []state.Permission `json:"scope"`
			CSR        string             `json:"csr_pem"`
			TTLSeconds int64              `json:"ttl_seconds"`
		}
		if !decode(&input) {
			return
		}
		if s.cfg.Issuer == nil {
			fail(http.StatusConflict, "client_ca_unconfigured", "Configure access_control client_ca with a Caddy pki authority before issuing certificates.")
			return
		}
		request, err := clientca.ParseRequest(input.CSR)
		if err != nil || input.TTLSeconds < 0 || input.TTLSeconds > int64(clientca.MaxTTL/time.Second) {
			reply(http.StatusCreated, nil, state.ErrInvalid)
			return
		}
		issued, err := s.cfg.Issuer.Issue(request, input.Name, time.Duration(input.TTLSeconds)*time.Second)
		switch {
		case errors.Is(err, clientca.ErrInvalidRequest):
			reply(http.StatusCreated, nil, state.ErrInvalid)
			return
		case err != nil:
			fail(http.StatusServiceUnavailable, "client_ca_unavailable", "The client certificate authority cannot sign right now.")
			return
		}
		info, err := s.store.RegisterCertificate(ctx, actor, parts[1], state.CertificateInput{
			Name: input.Name, Audience: input.Audience, Scope: input.Scope, PEM: issued.LeafPEM})
		reply(http.StatusCreated, struct {
			Certificate state.CertificateInfo `json:"certificate"`
			LeafPEM     string                `json:"certificate_pem"`
			ChainPEM    string                `json:"chain_pem"`
		}{info, issued.LeafPEM, issued.ChainPEM}, err)
	case len(parts) == 5 && parts[0] == "users" && parts[2] == "certificates" && parts[4] == "revoke":
		if !method(http.MethodPost) || !decode(&struct{}{}) {
			return
		}
		err := s.store.RevokeCertificate(ctx, actor, parts[1], parts[3])
		reply(http.StatusOK, struct {
			Revoked bool `json:"revoked"`
		}{Revoked: err == nil}, err)
	case len(parts) == 3 && parts[0] == "users" && parts[2] == "webhooks":
		if !method(http.MethodGet, http.MethodPost) {
			return
		}
		if r.Method == http.MethodGet {
			if !noQuery() {
				return
			}
			items, err := s.store.ListWebhooks(ctx, parts[1])
			reply(http.StatusOK, struct {
				Items []state.WebhookInfo `json:"items"`
			}{Items: items}, err)
			return
		}
		var input state.WebhookInput
		if !decode(&input) {
			return
		}
		info, secret, err := s.store.CreateWebhook(ctx, actor, s.cfg.Sealer, parts[1], input)
		if errors.Is(err, state.ErrNoSealer) {
			fail(http.StatusConflict, "webhook_key_unconfigured", "Configure access_control webhook_key_file before creating HMAC webhooks.")
			return
		}
		reply(http.StatusCreated, struct {
			Webhook state.WebhookInfo `json:"webhook"`
			Secret  string            `json:"secret"`
		}{info, secret}, err)
	case len(parts) == 5 && parts[0] == "users" && parts[2] == "webhooks" && parts[4] == "revoke":
		if !method(http.MethodPost) || !decode(&struct{}{}) {
			return
		}
		err := s.store.RevokeWebhook(ctx, actor, parts[1], parts[3])
		reply(http.StatusOK, struct {
			Revoked bool `json:"revoked"`
		}{Revoked: err == nil}, err)
	case len(parts) == 3 && parts[0] == "roles" && parts[2] == "activation":
		if !method(http.MethodPut) {
			return
		}
		var input struct {
			Automatic *bool `json:"automatic"`
		}
		if !decode(&input) {
			return
		}
		if input.Automatic == nil {
			fail(http.StatusBadRequest, "invalid_request", "An explicit boolean automatic field is required.")
			return
		}
		value, err := s.store.SetRoleActivation(ctx, actor, parts[1], *input.Automatic)
		reply(http.StatusOK, value, err)
	case len(parts) == 4 && parts[0] == "users" && parts[2] == "invitations" && parts[3] == "revoke":
		if !method(http.MethodPost) || !decode(&struct{}{}) {
			return
		}
		value, err := s.store.RevokeInvitation(ctx, actor, parts[1])
		reply(http.StatusOK, value, err)
	case len(parts) == 1 && parts[0] == "roles":
		if !method(http.MethodGet, http.MethodPost) {
			return
		}
		if r.Method == http.MethodPost {
			var input state.RoleInput
			if !decode(&input) {
				return
			}
			value, err := s.store.CreateRole(ctx, actor, input)
			reply(http.StatusCreated, value, err)
			return
		}
		limit, after, err := pageQuery(r.URL)
		if err != nil || (after != "" && !identifier.MatchString(after)) {
			fail(http.StatusBadRequest, "invalid_request", "The pagination parameters are invalid.")
			return
		}
		roles, err := s.store.ListRoles(ctx, limit, after)
		selected := len(roles)
		if err == nil {
			roles, err = boundedPage(roles)
		}
		if roles == nil {
			roles = []state.Role{}
		}
		value := struct {
			Items     []state.Role `json:"items"`
			NextAfter string       `json:"next_after,omitempty"`
		}{Items: roles}
		if len(roles) > 0 && (selected == limit || len(roles) < selected) {
			value.NextAfter = roles[len(roles)-1].ID
		}
		reply(http.StatusOK, value, err)
	case len(parts) == 3 && parts[0] == "roles" && parts[2] == "permissions":
		if !method(http.MethodPut) {
			return
		}
		var input permissionsInput
		if !decode(&input) {
			return
		}
		if input.Permissions == nil {
			fail(http.StatusBadRequest, "invalid_request", "An explicit permissions array is required.")
			return
		}
		value, err := s.store.SetRolePermissions(ctx, actor, parts[1], *input.Permissions)
		reply(http.StatusOK, value, err)
	case len(parts) == 1 && parts[0] == "check":
		if !method(http.MethodPost) {
			return
		}
		var input state.AccessCheck
		if !decode(&input) {
			return
		}
		value, err := s.store.CheckAccess(ctx, input)
		reply(http.StatusOK, value, err)
	case len(parts) == 1 && parts[0] == "audit":
		if !method(http.MethodGet) {
			return
		}
		limit, after, err := pageQuery(r.URL)
		if err != nil {
			fail(http.StatusBadRequest, "invalid_request", "The pagination parameters are invalid.")
			return
		}
		var sequence uint64
		if after != "" {
			sequence, err = strconv.ParseUint(after, 10, 64)
		}
		if err != nil || (after != "" && strconv.FormatUint(sequence, 10) != after) {
			fail(http.StatusBadRequest, "invalid_request", "The pagination parameters are invalid.")
			return
		}
		events, err := s.store.Audit(ctx, limit, sequence)
		value := struct {
			Items     []auditView `json:"items"`
			NextAfter uint64      `json:"next_after,omitempty"`
		}{Items: make([]auditView, 0, len(events))}
		for _, event := range events {
			value.Items = append(value.Items, auditView{
				AuditEvent: event, Actor: "local:uid:" + strconv.FormatUint(uint64(event.ActorUID), 10),
			})
		}
		if err == nil {
			value.Items, err = boundedPage(value.Items)
		}
		if len(value.Items) > 0 && (len(events) == limit || len(value.Items) < len(events)) {
			value.NextAfter = value.Items[len(value.Items)-1].Sequence
		}
		reply(http.StatusOK, value, err)
	case len(parts) == 1 && parts[0] == "backups":
		if !method(http.MethodGet, http.MethodPost) {
			return
		}
		if r.Method == http.MethodGet {
			if !noQuery() {
				return
			}
			items, err := s.store.BackupInventory(ctx)
			reply(http.StatusOK, struct {
				Items []state.BackupEntry `json:"items"`
			}{items}, err)
			return
		}
		if !decode(&struct{}{}) {
			return
		}
		value, err := s.store.Backup(ctx, actor)
		reply(http.StatusCreated, value, err)
	case len(parts) == 2 && parts[0] == "backups" && parts[1] == "reconcile":
		var input struct {
			Apply bool `json:"apply"`
		}
		if !method(http.MethodPost) || !decode(&input) {
			return
		}
		value, err := s.store.ReconcileBackups(ctx, actor, input.Apply)
		reply(http.StatusOK, value, err)
	case len(parts) == 2 && parts[0] == "backups" && parts[1] == "prune":
		var input struct {
			Keep          int  `json:"keep"`
			OlderThanDays int  `json:"older_than_days"`
			Apply         bool `json:"apply"`
		}
		if !method(http.MethodPost) || !decode(&input) {
			return
		}
		removed, err := s.store.PruneBackups(ctx, actor, input.Keep, time.Duration(input.OlderThanDays)*24*time.Hour, input.Apply)
		reply(http.StatusOK, struct {
			Applied bool     `json:"applied"`
			Removed []string `json:"removed"`
		}{input.Apply, removed}, err)
	case len(parts) == 3 && parts[0] == "backups" && parts[2] == "content":
		// Export to independent storage: the verified backup streams to the
		// local operator; the destination is chosen client-side, never here.
		if !method(http.MethodGet) || !noQuery() {
			return
		}
		file, entry, err := s.store.OpenBackup(ctx, parts[1])
		if err != nil {
			reply(http.StatusOK, nil, err)
			return
		}
		defer file.Close()
		w.Header().Set("Content-Type", "application/vnd.sqlite3")
		w.Header().Set("Huisclos-Backup-Sha256", entry.SHA256)
		w.Header().Set("Content-Length", strconv.FormatInt(entry.Size, 10))
		w.WriteHeader(http.StatusOK)
		_, _ = io.Copy(w, file)
	default:
		fail(http.StatusNotFound, "not_found", "The requested endpoint does not exist.")
	}
}

func pageQuery(value *url.URL) (int, string, error) {
	query, err := url.ParseQuery(value.RawQuery)
	if err != nil {
		return 0, "", state.ErrInvalid
	}
	for key, values := range query {
		if (key != "limit" && key != "after") || len(values) != 1 || values[0] == "" {
			return 0, "", state.ErrInvalid
		}
	}
	limit := 100
	if raw := query.Get("limit"); raw != "" {
		limit, err = strconv.Atoi(raw)
		if err != nil || limit < 1 || limit > 200 || strconv.Itoa(limit) != raw {
			return 0, "", state.ErrInvalid
		}
	}
	return limit, query.Get("after"), nil
}

func stateError(err error) (int, string, string) {
	switch {
	case errors.Is(err, errResponseLimit):
		return http.StatusInternalServerError, "response_too_large", "The response exceeds the supported size."
	case errors.Is(err, context.DeadlineExceeded), errors.Is(err, context.Canceled):
		return http.StatusGatewayTimeout, "operation_timeout", "The operation was canceled or exceeded its deadline."
	case errors.Is(err, state.ErrInvalid):
		return http.StatusBadRequest, "invalid_request", "The request is invalid."
	case errors.Is(err, state.ErrNotFound):
		return http.StatusNotFound, "not_found", "The requested object does not exist."
	case errors.Is(err, state.ErrBootstrapped):
		return http.StatusConflict, "already_bootstrapped", "Initial administration has already been provisioned."
	case errors.Is(err, state.ErrLastAdmin):
		return http.StatusConflict, "last_administrator", "The last administrator cannot be removed."
	case errors.Is(err, state.ErrImmutableRole):
		return http.StatusConflict, "immutable_role", "The built-in administration role cannot be changed."
	case errors.Is(err, state.ErrForbidden):
		return http.StatusForbidden, "scope_exceeds_rights", "The requested scope exceeds the owner's current rights."
	case errors.Is(err, state.ErrUserState):
		return http.StatusConflict, "invalid_user_state", "The operation is not allowed in the user's current state."
	case errors.Is(err, state.ErrConflict), errors.Is(err, state.ErrExists):
		return http.StatusConflict, "conflict", "The operation conflicts with current state."
	case errors.Is(err, state.ErrFull):
		return http.StatusInsufficientStorage, "storage_full", "The state volume is full; free space, then run backups reconcile."
	case errors.Is(err, state.ErrClosed), errors.Is(err, state.ErrLocked), errors.Is(err, state.ErrBusy),
		errors.Is(err, state.ErrSchema), errors.Is(err, state.ErrIntegrity), errors.Is(err, state.ErrUnsafePath):
		return http.StatusServiceUnavailable, "state_unavailable", "The security state is unavailable."
	default:
		return http.StatusInternalServerError, "internal_error", "The operation could not be completed."
	}
}
