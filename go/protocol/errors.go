package protocol

import "errors"

// ErrInvalidProtocol deliberately collapses malformed protocol input.
var ErrInvalidProtocol = errors.New("invalid BrewMDM protocol value")
