package domain

const OSUnknown = "unknown"

type HostRecord struct {
	HostID          string
	Hostname        string
	Addresses       []string
	Platform        string
	Architecture    string
	OSDistribution  string
	OSVersion       string
	Zone            string
	Environment     string
	BusinessSystem  string
	Owner           string
	Criticality     string
	Authorized      bool
	AllowedProfiles []string
	Labels          []string
	Transport       string
	AuthRef         string
	KnownHostsRef   string
	HostKeyPolicy   string
}

func (h HostRecord) Validate() error {
	if !ValidHostID(h.HostID) {
		return fail(CodeInvalidID, "host_id is invalid")
	}
	if h.OSDistribution == "" || h.OSVersion == "" {
		return fail(CodeInvalidCanonical, "os fields cannot be empty; use unknown")
	}
	if h.HostKeyPolicy != "strict" {
		return fail(CodeInvalidCanonical, "host key policy must remain strict")
	}
	return nil
}
