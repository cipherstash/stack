package auth

import (
	"context"
	"fmt"

	"github.com/cipherstash/stack/languages/golang/internal/guest"
	"github.com/tetratelabs/wazero/api"
)

// CRN is a parsed workspace CRN (CipherStash resource name). A CRN has the
// workspace's region, the workspace's id, and an optional service name.
// The text form is crn:<region>:<workspace id>, with :<service name>
// after it when there is one.
//
// Get a CRN from [ProfileStore.ParseCRN]. The zero CRN names no workspace.
type CRN struct {
	region      string
	workspaceID string
	serviceName string
}

// ParseCRN parses text as a workspace CRN. The guest parses it with the
// same parser that stack-auth's strategies use, so a CRN that ParseCRN
// accepts is one they accept.
//
// Text that is not a workspace CRN is [ErrConfig]. ParseCRN reads no
// profile data, so it works on a store from [OpenWithoutProfile] too.
func (s *ProfileStore) ParseCRN(ctx context.Context, text string) (CRN, error) {
	out, err := s.callArgs(ctx, func(i *instance) api.Function { return i.authValidateCRN }, guest.BufArg([]byte(text)))
	if err != nil {
		return CRN{}, err
	}
	return crnParts(out)
}

// crnParts reads the answer of sa_auth_validate_crn.
func crnParts(out []byte) (CRN, error) {
	fields, err := object("sa_auth_validate_crn", out)
	if err != nil {
		return CRN{}, err
	}
	var c CRN
	if c.region, err = fields.text("region"); err != nil {
		return CRN{}, err
	}
	if c.workspaceID, err = fields.text("workspace_id"); err != nil {
		return CRN{}, err
	}
	if c.serviceName, err = fields.optionalText("service_name"); err != nil {
		return CRN{}, err
	}
	if c.region == "" || c.workspaceID == "" {
		return CRN{}, fields.refuse("it has an empty region or workspace id")
	}
	return c, nil
}

// Region is the region the workspace is in, such as ap-southeast-2.aws.
func (c CRN) Region() string { return c.region }

// WorkspaceID is the id of the workspace.
func (c CRN) WorkspaceID() string { return c.workspaceID }

// ServiceName is the CRN's service name, or "" when it has none.
func (c CRN) ServiceName() string { return c.serviceName }

// IsZero reports whether c is the zero CRN, which names no workspace.
func (c CRN) IsZero() bool { return c == CRN{} }

// String is the CRN's text form. The zero CRN is "".
func (c CRN) String() string {
	if c.IsZero() {
		return ""
	}
	text := "crn:" + c.region + ":" + c.workspaceID
	if c.serviceName != "" {
		text += ":" + c.serviceName
	}
	return text
}

// WorkspaceStoreForCRN is [ProfileStore.WorkspaceStore] for the workspace
// that crn names. WorkspaceStoreForCRN never returns the current
// workspace's store in its place.
//
// The store does not need profile data on this machine. If there is none
// for the workspace, reads from the store report [ErrNotFound]. On a store
// from [OpenWithoutProfile] it reports [ErrNoProfile]. The zero CRN is
// [ErrConfig].
func (s *ProfileStore) WorkspaceStoreForCRN(ctx context.Context, crn CRN) (*ProfileStore, error) {
	if crn.IsZero() {
		return nil, fmt.Errorf("%w: the CRN is the zero CRN, which names no workspace", ErrConfig)
	}
	return s.WorkspaceStore(ctx, crn.workspaceID)
}
