# Glossary

## ASN

Definition: an Autonomous System Number identifying a routed network.
Why care: it helps group endpoints by network operator.
Where shown: endpoint infrastructure sections.

## BGP Prefix

Definition: the announced IP range containing an endpoint.
Why care: endpoint IPs in the same prefix may share routing.
Where shown: ASN/BGP enrichment.

## RDAP

Definition: a structured registry protocol for IP/domain registration data.
Why care: it is preferred over unstructured WHOIS.
Where shown: registry enrichment.

## GeoIP

Definition: approximate IP geolocation from local or configured data.
Why care: it provides a rough location hint, not proof of physical location.
Where shown: approximate geolocation sections.

## PTR

Definition: reverse DNS record for an IP address.
Why care: it may reveal operator naming, but is not authoritative ownership.
Where shown: DNS enrichment.

## TTL

Definition: DNS time-to-live.
Why care: it controls cache lifetime and can indicate frequently changing DNS.
Where shown: DNS records.

## QUIC

Definition: UDP-based transport used by Hysteria 2 and other protocols.
Why care: TCP checks do not prove QUIC availability.
Where shown: Hysteria 2 sections.

## SNI

Definition: Server Name Indication sent during TLS-style handshakes.
Why care: many proxy configs depend on it.
Where shown: TLS/REALITY/Hysteria TLS sections.

## ALPN

Definition: TLS application protocol negotiation.
Why care: some transports require specific protocol negotiation.
Where shown: TLS settings when present.

## REALITY

Definition: an Xray security mode with client-visible fields such as public key
and short ID.
Why care: it affects generated config validation.
Where shown: REALITY/TLS sections.

## Short ID

Definition: a REALITY client-visible identifier.
Why care: it is credential-adjacent and redacted/presence-reported.
Where shown: REALITY settings.

## Public Key

Definition: client-visible key material for some protocols.
Why care: it may be sensitive to publish even if not a private key.
Where shown: REALITY/Hysteria certificate pin presence.

## Certificate Pin

Definition: a configured certificate hash/pin.
Why care: it constrains TLS trust and may be sensitive.
Where shown: Hysteria 2 TLS.

## Obfuscation

Definition: protocol camouflage such as Hysteria 2 salamander/gecko settings.
Why care: it is not encryption and may require a password.
Where shown: Hysteria 2 obfuscation.

## Port Hopping

Definition: using multiple UDP ports or ranges.
Why care: a single TCP port check does not represent it.
Where shown: Hysteria 2 transport and port set.

