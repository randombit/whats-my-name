# chaingen

Generates the name-constraints corpus: one `.chain` file in, one directory
of certificates out. Every certificate is encoded field by field by
chaingen's own DER writer; libraries are only used to derive keys and
compute signatures. Nothing re-canonicalizes, sorts, deduplicates or
validates what a test case asks for, so a test can express any shape,
malformed ones included.

```sh
cargo build --release
./target/release/chaingen ../testcases --out ../out --force
```

The output feeds `test_nc_chains.py` unchanged.

## Command line

```
chaingen [OPTIONS] INPUTS...
```

`INPUTS` are `.chain` files or directories, which are searched recursively.
The case name is the file stem.

| option | default | |
|---|---|---|
| `--out DIR` | `out` | output root |
| `--force` | off | replace existing case directories |
| `--only CASE` | all | generate only this case (repeatable) |
| `--check` | off | parse and build everything, write nothing |
| `--start-date YYYY-MM-DD` | `2026-01-01` | default notBefore (midnight UTC) |
| `--duration DAYS` | `3650` | default lifetime |
| `--key-type ecdsa\|rsa` | `ecdsa` | default key type |
| `--curve p-256\|p-384\|p-521` | `p-256` | default curve |
| `--rsa-bits N` | `2048` | default RSA size |
| `--hash sha256\|sha384\|sha512` | `sha256` | signature hash for every certificate |

Errors are reported as `file:line:col: message`.

### Output

```
OUT/trust-anchor.pem, trust-anchor.key.pem   the root shared by every chain
OUT/CASE/NN-ID.cert.pem, NN-ID.key.pem       NN = position, 00 is the root
OUT/CASE/chain.pem          leaf first, then intermediates; no root
OUT/CASE/all.pem            every certificate in declaration order, root first
OUT/CASE/trust-anchor.pem   the case's trust anchor
OUT/CASE/metadata.json      name, expected, description, references, notes, files
```

The trust anchor at `00` is the shared root unless the case declares its
own `anchor`, in which case `00` and `CASE/trust-anchor.pem` are that
certificate instead. A harness that loads `OUT/trust-anchor.pem` once
should skip cases whose `trust-anchor.pem` differs from it.

Output is deterministic: the same inputs and options give byte-identical
files.
- EC private keys are SHAKE-256 of the case name and certificate id, reduced into range.
- RSA keys come from a ChaCha20 stream seeded with SHA-256 of the same label.
- Serials are SHA-256 of the same label: 20 bytes with the top bit cleared.
- ECDSA signatures use RFC 6979 nonces. They match OpenSSL's `nonce-type:1` for every curve and hash.
- The shared root is derived under the fixed label `trust-anchor`, so it is the same whichever cases a run selects.

## The language

A file describes one test case: a few metadata declarations, then the
certificates in issuance order.

```
expected valid
description "A dNSName below a permitted DNS subtree is valid."
reference "RFC 5280 4.2.1.10"

ca dns-ca issued-by root {
  subject "C=US,O=NC Tests,CN=DNS Constrained CA"
  name-constraints {
    permitted { dns "example.com" }
  }
}

cert leaf issued-by dns-ca {
  subject ""
  san { dns "www.example.com" }
}
```

### Lexical structure

The DSL uses der-ascii's tokens throughout, so `der { ... }` blocks need no
special quoting.
- `#` starts a comment that runs to the end of the line.
- A word runs until whitespace or one of `` {}[]`"# ``.
- `"..."` is a byte string. Escapes are `\\`, `\"`, `\n`, `\xHH`, and `\uXXXX`/`\UXXXXXXXX` for values up to 0xff. Other text is taken as its UTF-8 bytes.
- `` `hex` `` is a byte string written in hex.

`+` is not a delimiter, so separate it from its neighbours with spaces.

### Metadata

| declaration | |
|---|---|
| `expected WORD` or `expected "text"` | required; copied to `metadata.json` (the harness reads it) |
| `description TEXT` | optional, at most once |
| `reference TEXT` | repeatable |
| `note TEXT` | repeatable |

`TEXT` is one or more string literals. Adjacent strings are joined with a
single space, so long text can be wrapped across lines.

### Certificates

```
anchor ID { FIELD* }
ca     ID (issued-by ISSUER | self-signed) { FIELD* }
cert   ID (issued-by ISSUER | self-signed) { FIELD* }
```

`root` is the shared trust anchor (`C=US, O=NC Tests, CN=NC Test Root`).
It is implicitly the first certificate of every chain and cannot be
redeclared.
- `ISSUER` is `root` or any id in the file, including one declared later. A certificate needs only its issuer's name and key, so issuers can form loops.
- Ids use `[A-Za-z0-9_.-]`.
- `self-signed` makes a certificate signed by its own key. It is not trusted unless the test arranges it.

`anchor` replaces `root` for one case, for tests about the trust anchor
itself (an expired, version 1 or badly self-signed anchor). It is a
self-signed `ca`. It must be the first certificate declared, there can be
only one, and `root` cannot be used in that case.

`ca` and `cert` differ only in their default extensions (below). Nothing
stops a `cert` from issuing, a `ca` from being a leaf, or name constraints
from appearing on a leaf.

| field | |
|---|---|
| `subject NAME` | required; `subject ""` is the empty Name |
| `issuer-name NAME` | the issuer field; default is the signer's subject, byte for byte |
| `serial N` | decimal (minimal two's complement, any size, negatives allowed), or `` `hex` `` for the INTEGER contents verbatim |
| `not-before TIME` | default `--start-date` |
| `not-after TIME` | default notBefore + `days` |
| `days N` | lifetime in days, default `--duration`; excludes `not-after` |
| `key ecdsa [p-256\|p-384\|p-521]`, `key rsa [BITS]` | this certificate's key; defaults from the command line |
| `key same-as ID` | the key of `root` or a certificate declared earlier (cross-certificates, rollovers) |
| `path-len N` | pathLenConstraint in the default basicConstraints |
| `omit DEFAULT` | drop one default extension; repeat for several. `omit all` drops all five |
| `version v1\|v2\|v3\|N` | default `v3`. `v1` leaves the field out; `N` is the INTEGER value itself (v3 is 2) |
| `issuer-unique-id V`, `subject-unique-id V` | `"..."` or `` `hex` `` makes a BIT STRING with no unused bits; `der { ... }` is the whole `[1]`/`[2]` TLV. Placed after the SPKI, whatever the version |
| `tbs-signature-algorithm der { ... }` | the AlgorithmIdentifier inside the TBSCertificate; default is the signer's |
| `signature-algorithm der { ... }` | the outer AlgorithmIdentifier; default is the signer's |
| `corrupt-signature` | flip the low bit of the signature's last byte |
| `authority-key-id [CRIT] { PART* }` | authorityKeyIdentifier with the parts written, in order (below) |
| `san [CRIT] { GENERALNAME* }` | subjectAltName |
| `issuer-alt-name [CRIT] { GENERALNAME* }` | issuerAltName |
| `name-constraints [CRIT] { SECTION* }` | nameConstraints |
| `eku [CRIT] { PURPOSE* }` | extKeyUsage |
| `key-usage [CRIT] { BIT* }` | keyUsage |
| `basic-constraints [CRIT] { ... }` | basicConstraints from `ca` and `path-len N`, in the order written |
| `extension OID [CRIT] der { ... }` | any extension; der-ascii gives the value inside the OCTET STRING |
| `extension der { ... }` | a complete Extension TLV, verbatim |

The extension fields (`san` through `extension`, and `authority-key-id`) may repeat. Each
occurrence is a separate extension, so two `name-constraints` blocks make
a certificate with two nameConstraints extensions. Every other field
appears at most once, except `omit`.

`CRIT` is `critical` or `non-critical`. `critical` encodes `BOOLEAN TRUE`.
`non-critical` leaves the field out, as DER requires for the DEFAULT; to
get an explicit `FALSE`, use `extension der { ... }`.

An `authority-key-id` PART is `key-id`, `issuer` or `serial`. Alone,
each identifies the signer's certificate: the SHA-1 keyIdentifier of its
key, its issuer field as one directoryName, and its serial number. Each
also takes an explicit value: `` key-id `hex` ``, `issuer { GENERALNAME* }`, or
`serial N`. The block replaces the default authorityKeyIdentifier and is
non-critical unless marked. `authority-key-id { }` is an empty
SEQUENCE.

`TIME` is a string, `"2030-06-01"` or `"2030-06-01T12:00:00Z"` (a `±HH:MM`
offset is also accepted and converted to UTC). It is encoded as UTCTime
for 1950–2049 and as GeneralizedTime otherwise. For any other encoding,
write `der { UTCTime { "..." } }`. `days` can't be combined with a
`der` `not-before`.

### Default extensions

Unless told otherwise, a certificate gets the following extensions, in
this order:

| default | `omit` name | value |
|---|---|---|
| basicConstraints, critical | `basic-constraints` | `cA TRUE` for `ca`, empty for `cert`; plus `path-len` |
| keyUsage, critical | `key-usage` | `ca`: digitalSignature, keyCertSign, cRLSign. `cert`: digitalSignature, keyEncipherment |
| subjectKeyIdentifier | `subject-key-id` | SHA-1 of the subjectPublicKey bits |
| authorityKeyIdentifier | `authority-key-id` | keyIdentifier from the issuer's key; `issued-by` only |
| *the certificate's own extensions, in the order written* | | |
| extKeyUsage | `eku` | serverAuth; `cert` only |

A default is dropped when it is `omit`ted, or when the certificate writes
an extension with the same OID: `basic-constraints { ... }`,
`key-usage { ... }`, `eku { ... }` or `extension OID ...`. In that case the
written one takes the same position as the certificate's other written
extensions.

`extension der { ... }` never replaces a default, because it has no OID
the parser looks at. Use it to put a second copy of an extension
alongside a default one, or to write a malformed Extension.

`path-len` is an error when the default basicConstraints is omitted or
replaced. Put `path-len N` inside `basic-constraints { ... }` instead.

Default criticality of the extension fields:

| field | default |
|---|---|
| `san` | critical exactly when the subject is the empty Name (RFC 5280 4.2.1.6) |
| `name-constraints`, `key-usage`, `basic-constraints` | critical |
| `issuer-alt-name`, `eku`, `extension OID` | non-critical |

`eku` purposes are `server-auth`, `client-auth`, `code-signing`,
`email-protection`, `time-stamping`, `ocsp-signing`, `any`, or a dotted
OID.

`key-usage` bits are:
- `digital-signature`
- `non-repudiation` (or `content-commitment`)
- `key-encipherment`
- `data-encipherment`
- `key-agreement`
- `key-cert-sign`
- `crl-sign`
- `encipher-only`
- `decipher-only`

They are encoded as a named-bit DER BIT STRING, with trailing zero bits
dropped.

### Names

A `NAME` takes one of three forms.

**Shorthand string.** RDNs are separated by `,`, and `+` joins AVAs into
one multi-valued RDN. Both are encoded **in the order written**: the
first RDN written is the first in the SEQUENCE, and AVAs are not sorted.
```
subject "C=US,O=Example,CN=Alice"
subject "C=US,O=Example+OU=Engineering,CN=Alice"
```
- Whitespace around types and values is ignored.
- A backslash escapes the next byte, so `\,` `\+` `\=` `\\` and `\ ` (a
  significant edge space) are literal. The string literal's own escapes
  are processed first, so in the file these are written `\\,` `\\+` and
  so on: `subject "CN=Doe\\, Jane"`. The block form avoids this.
- `""` is the empty Name.

**Block.** Here each value can have its own string type. Every AVA is its
own RDN unless joined with `+` or grouped with `rdn { ... }`.
```
subject {
  c "US"
  o "Example" + ou "Engineering"      # one RDN, two AVAs
  rdn { ou "Engineering" o "Example" }  # same, deliberately non-canonical order
  cn bmp "Alice"
  cn der { PrintableString { "x*y" } }  # value TLV verbatim
}
```

**Raw.** `der { ... }` gives the whole Name TLV.

Attribute types:

| attribute | keywords |
|---|---|
| countryName | `c`, `country` |
| stateOrProvinceName | `st`, `state` |
| localityName | `l`, `locality` |
| streetAddress | `street` |
| organizationName | `o`, `org`, `organization` |
| organizationalUnitName | `ou`, `organizational-unit` |
| commonName | `cn`, `common-name` |
| surname | `sn`, `surname` |
| serialNumber | `serial`, `serial-number` |
| title | `title` |
| postalCode | `postal-code` |
| givenName | `gn`, `given-name` |
| dnQualifier | `dn-qualifier` |
| pseudonym | `pseudonym` |
| emailAddress | `email`, `email-address` |
| domainComponent | `dc`, `domain-component` |
| userId | `uid`, `user-id` |
| any other type | a dotted OID |

Keywords are case-insensitive, and `_` is accepted for `-`.

When no string type is given, the default is:
- PrintableString for `c`, `serial`, `dn-qualifier` and
  jurisdictionCountryName (1.3.6.1.4.1.311.60.2.1.3);
- IA5String for `email` and `dc`;
- UTF8String otherwise.

String types are `utf8`, `printable`, `ia5`, `bmp` (UTF-16BE), `universal`
(UTF-32BE), `t61`/`teletex`, `numeric` and `visible`. Values are not
checked against the type's character set: `printable "a*b"` encodes as
written.

### GeneralNames

| form | tag |
|---|---|
| `dns "..."` | `[2]` dNSName |
| `email "..."`, `rfc822 "..."` | `[1]` rfc822Name |
| `uri "..."` | `[6]` URI |
| `ip ADDR` | `[7]` iPAddress |
| `dirname NAME` | `[4]` directoryName (explicit) |
| `rid OID` | `[8]` registeredID |
| `othername OID STRTYPE "..."` | `[0]` otherName with a string value |
| `othername OID der { ... }` | `[0]` otherName; der-ascii is the value inside `[0] EXPLICIT` |
| `der { ... }` | any GeneralName TLV, verbatim |

String contents are bytes as written: embedded NULs, trailing dots, quoted
local parts and non-ASCII all go through untouched.

`ip` takes one of:
- `ADDR`;
- `ADDR/PREFIX`, which keeps host bits after the prefix;
- `ADDR/MASK`, with any mask of the same family, including non-contiguous ones;
- a hex literal, taken verbatim (any length).

`ADDR` is either family, written bare (`10.0.0.0/8`) or quoted.

### Name constraints

```
name-constraints [CRIT] {
  permitted { SUBTREE* }
  excluded  { SUBTREE* }
}
```

Sections are emitted in the order written. They may repeat, be empty, or
be absent, so `name-constraints {}` is an empty SEQUENCE.

A `SUBTREE` is either:
- `GENERALNAME [min N] [max N]`, where `min` and `max` are emitted whenever written, even `min 0`; or
- `subtree der { ... }`, a whole GeneralSubtree verbatim.

### der-ascii

`der { ... }` accepts the full [der-ascii](https://github.com/google/der-ascii)
language, implemented natively and differentially tested against the
reference `ascii2der` (`tests/ascii2der.rs`). Its forms are:
- tags: `SEQUENCE { }`, `[0 PRIMITIVE] { }`, `[APPLICATION 2] { }`;
- integers, OIDs, `TRUE`/`FALSE`;
- `u"..."`/`U"..."`, which are UTF-16 and UTF-32;
- `` b`101` `` bit strings;
- `indefinite`, `long-form:N` and `adjust-length:N`.

It can stand in at these points:

| where | what the block is |
|---|---|
| `subject der`, `issuer-name der`, `dirname der` | the Name TLV |
| `ATTR der` in a name block | the attribute value TLV |
| `not-before der`, `not-after der` | the Time TLV |
| `der` as a GeneralName | the GeneralName TLV |
| `subtree der` | the GeneralSubtree TLV |
| `othername OID der` | the value inside `[0] EXPLICIT` |
| `extension OID der` | the extension value, inside the OCTET STRING |
| `extension der` | the whole Extension TLV |
| `signature-algorithm der`, `tbs-signature-algorithm der` | the AlgorithmIdentifier TLV |
| `issuer-unique-id der`, `subject-unique-id der` | the whole `[1]`/`[2]` TLV |

Dotted OIDs written in the DSL itself (attribute types, `extension OID`,
`rid`, `othername`, EKU purposes) may have arcs of any size, such as the
128-bit arcs under `2.25`. Inside `der { ... }`, `OBJECT_IDENTIFIER`
arcs are limited to 32 bits, as in `ascii2der`; write a larger OID's
contents in hex: `` OBJECT_IDENTIFIER { `6983f09d...` } ``.

## Differences from the former Python generator

- **No intermediate library.** Encoding was previously done by pyca/cryptography.
  chaingen encodes everything itself, so nothing:
  - sorts SET members;
  - strips DN whitespace;
  - deduplicates extensions;
  - parses IP addresses.

  The Python generator's own guard rails are also gone. It refused empty
  subjects without a SAN, name constraints on leaves, and issuance from
  non-CA certificates.

  The escape hatches that worked around all of this are gone:
  `allow_non_ca_issuer`, `unknown_extensions`, `raw_extensions`,
  `subject_der_*`, `issuer_der_*` and `general_name_der_*`. Their jobs are
  now done by `issuer-name`, `extension`, and `der { ... }` in place of
  any structure.
- **`root` is implicit.** Chains reference it directly, so there is no
  placeholder root to declare. Its key no longer depends on which case
  came first in a run.
- **Extension order.** Written extensions sit between AKI and the default
  EKU. The Python generator appended injected extensions after EKU, so 17
  converted cases changed order. Their contents are otherwise identical.
- **Keys and signatures are deterministic** for every key type, including RSA.
