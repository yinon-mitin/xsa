# Request Profiles

Request profiles are versioned data records, not hardcoded behavior. They may
include application, platform, application version, profile revision, exact
User-Agent, Accept, Accept-Encoding, Accept-Language, optional headers, HTTP
version preference, redirect behavior, verification method, verification date,
evidence note, deprecation status, and unknown behavior.

Capture only from authorized server logs, controlled endpoints, local reverse
proxies, or local debugging environments. Do not capture, bundle, or reproduce a
real user's hardware identifier.

Device-identity headers are disabled by default. If enabled in a later phase,
XSA generates a nonpersistent local test identifier.
