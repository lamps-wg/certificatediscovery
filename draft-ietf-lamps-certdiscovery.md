---
title: "A Mechanism for X.509 Certificate Discovery"
abbrev: "Certificate Discovery"
category: std

docname: draft-ietf-lamps-certdiscovery-latest
submissiontype: IETF  # also: "independent", "editorial", "IAB", or "IRTF"
number:
date:
consensus: true
v: 3
# area: AREA
# workgroup: WG Working Group
keyword:
 - Algorithm Agility
 - Operational Redundancy
 - Dual Use
venue:
#  group: WG
#  type: Working Group
#  mail: spasm@ietf.org
#  arch: https://mailarchive.ietf.org/arch/browse/spasm/
  github: "lamps-wg/certificatediscovery"
  latest: "https://lamps-wg.github.io/certificatediscovery/draft-ietf-lamps-certdiscovery.html"

author:
 -
    ins: T. Okubo
    fullname: Tomofumi Okubo
    organization: Penguin Securities Pte. Ltd.
    email: tomofumi.okubo+ietf@gmail.com

 -  name: Corey Bonnell
    ins: C. Bonnell
    org: TurboLight Solutions, LLC
    email: corey.bonnell@turbolightsolutions.com

 -
    ins: J. Gray
    fullname: John Gray
    organization: Entrust
    email: john.gray@entrust.com

 -
    ins: M. Ounsworth
    fullname: Mike Ounsworth
    organization: Entrust
    email: mike.ounsworth@entrust.com

 -
    ins: J. Mandel
    fullname: Joe Mandel
    organization: AKAYLA, Inc.
    email: joe@akayla.com

normative:

informative:


--- abstract

This document specifies a method to discover a referenced X.509 certificate associated with the current X.509 certificate. This enables efficient multi-certificate or fallback certificate handling in protocols. The objective is threefold: to enhance cryptographic agility, improve operational availability, and accommodate multi-key/certificate usage. The proposed method aims to maximize compatibility with existing systems and is designed to be legacy-friendly, making it suitable for environments with a mix of legacy and new implementations. It includes mechanisms to provide a URI from which the referenced X.509 certificate can be retrieved as well as information about the target certificate's signature and public key algorithm, empowering relying parties to make informed decisions on whether to retrieve the Referenced Certificate, and a certificate hash to ensure that the correct certificate was retrieved.

--- middle

# Introduction

Cryptographic agility and fallback often feature prominently in cryptographic migrations, whether it's migrating algorithms, infrastructures, keys, or some other aspect. Discovery is a key aspect of agility -- in this case meaning that an application holding an X.509 certificate for a peer can easily learn about and retrieve alternative versions of the certificate they are holding, a space that is under-served by existing X.509 extensions. To address these limitations, this document proposes a novel approach to certificate discovery utilizing the Subject Information Access extension within X.509 certificates.

The primary objective of this approach is to enable efficient multi-certificate handling in protocols, offering several key benefits. First, it enhances cryptographic agility by facilitating smooth transitions between different algorithms or X.509 certificate types. This is particularly valuable in scenarios where subscribers need to upgrade their cryptographic algorithms or adopt new certificate types while maintaining backward compatibility with existing systems.

Second, the proposed method improves operational availability by introducing redundancy in certificate usage. It enables the automatic discovery and use of Referenced Certificates that can serve as fallbacks, ensuring seamless continuity of services even in the event of expiration or revocation of the Current Certificate, or disruptions in the Certification Authority (CA) infrastructure.

Finally, the approach accommodates multi-key/certificate usage, allowing for a CA to indicate that two (or more) certificates are to be used together.


The proposed method is designed to maximize compatibility with existing systems, including legacy implementations. It leverages the subjectInfoAccess extension, which is already established in X.509 certificates, and does not require modifications to the referring certificates. This ensures ease of adoption and avoids disruptions to current certificate management practices.

# Conventions and Definitions

{::boilerplate bcp14-tagged}

## Definitions

For conciseness, this section defines several terms that are frequently used throughout this specification.

Current Certificate: the X.509 certificate from which discovery starts. It contains a subjectInfoAccess extension with the certDiscovery accessMethod pointing to a Referenced Certificate. It may also contain a certDiscoverySelfLocation URI referencing itself. The term describes the role of the certificate in discovery. It does not imply that the certificate is valid. A Current Certificate may be expired, revoked, or otherwise unusable (see {{unusable-current-certificate}}).

Referenced Certificate: The X.509 certificate that is referenced by the Current Certificate in the subjectInfoAccess extension certDiscovery accessMethod.

# Certificate Discovery Access Method

This document specifies the new certDiscovery access method for X.509 Subject Information Access (SIA) extension defined in {{!RFC5280}}.

The syntax of subject information access extension syntax is repeated here for convenience:

~~~
SubjectInfoAccessSyntax  ::=
         SEQUENCE SIZE (1..MAX) OF AccessDescription

AccessDescription  ::=  SEQUENCE {
         accessMethod          OBJECT IDENTIFIER,
         accessLocation        GeneralName  }
~~~

This document defines a new `SubjectInfoAccessSyntax` access method `id-ad-certDiscovery` which is an OBJECT IDENTIFIER that indicates the `accessMethod` is for carrying a certificate discovery description of a Referenced Certificate.

~~~
id-ad-certDiscovery OBJECT IDENTIFIER ::= { id-ad TBD }
~~~

The 'accessLocation' is a GeneralName otherName as defined in {{!RFC5280}}. Recall that, in the ASN.1 of Section 14 of {{!RFC5912}}, the type of otherName is defined as:

~~~
OTHER-NAME ::= TYPE-IDENTIFIER
~~~

This document defines the `RelatedCertificateDescriptor` type and its corresponding identifier as follows:

~~~
-- Other Name OID Arc --
id-on OBJECT IDENTIFIER ::= { id-pkix 8 }

-- Certificate Discovery Access Descriptor --
id-on-relatedCertificateDescriptor OBJECT IDENTIFIER ::= { id-on TBD }

on-RelatedCertificateDescriptor OTHER-NAME ::= {
      RelatedCertificateDescriptor IDENTIFIED BY id-on-relatedCertificateDescriptor
   }
~~~

When the `accessMethod` has a value of `id-ad-certDiscovery`, then the `accessLocation` MUST contain an `otherName` whose `type-id` is `id-on-relatedCertificateDescriptor` and the `value` is `RelatedCertificateDescriptor`.

`RelatedCertificateDescriptor` is defined as follows:

~~~
RelatedCertificateDescriptor ::= SEQUENCE {
   method CertDiscoveryMethod,
   signatureAlgorithm [0] AlgorithmIdentifier{SIGNATURE-ALGORITHM, {...}}
                          OPTIONAL,
   publicKeyAlgorithm [1] AlgorithmIdentifier{PUBLIC-KEY, {...}} OPTIONAL,
   certHash [2] RelatedCertificate OPTIONAL
} (WITH COMPONENTS { method (WITH COMPONENTS { byInclusion PRESENT }),
                     signatureAlgorithm ABSENT,
                     publicKeyAlgorithm ABSENT,
                     certHash ABSENT } |
   WITH COMPONENTS { ...,
                     method (WITH COMPONENTS { ..., byInclusion ABSENT }) })
~~~

A certificate MAY contain any number of `id-ad-certDiscovery` `AccessDescription`s. Each instance describes a single Referenced Certificate. Different instances MAY describe different Referenced Certificates, or MAY describe the same Referenced Certificate using different discovery methods (for example, `byUri` alongside `byLocalPolicy`) or different URIs.

Each component of the `RelatedCertificateDescriptor` is defined below.

## CertDiscoveryMethod

`CertDiscoveryMethod` describes the method by which the Referenced Certificate
can be retrieved.

`CertDiscoveryMethod` is defined by the following:

~~~
CertDiscoveryMethod ::= CHOICE {
   byUri IA5String,
   byInclusion Certificate,
   byLocalPolicy NULL,
   byOther [0] INSTANCE OF OTHER-DISCOVERY-METHOD
}
~~~

Depending on the method used, the other optional elements of `RelatedCertificateDescriptor`
can become either mandatory, recommended, or forbidden.

### byUri

The `byUri` method MUST provide a URI formatted according to {{!RFC3986}} from which the Referenced Certificate can be retrieved.

When the `CertDiscoveryMethod` is `byUri`, the fields `signatureAlgorithm` and `publicKeyAlgorithm` SHOULD be populated as described below so that an application can decide if the Referenced Certificate is likely to be useful before performing the retrieval. `certHash` MAY be populated. After performing the retrieval, the application MUST check that the populated `signatureAlgorithm`, `publicKeyAlgorithm`, and `certHash` match the retrieved certificate; if any do not match then the retrieval MUST be considered to have failed.

Note that two (or more) certificates can reference each other in cases where the URIs are pre-allocated prior to certificate issuance, and the certificates to be issued as a batch.

### byInclusion

The `byInclusion` method encodes the DER encoding of the Referenced Certificate directly into the Current Certificate. The Referenced Certificate MAY be extracted and used directly as a standalone certificate.

When the `CertDiscoveryMethod` is `byInclusion`, the fields `signatureAlgorithm`, `publicKeyAlgorithm`, and `certHash` MUST NOT be populated since the content is already present and would be redundant.

### byLocalPolicy

The `byLocalPolicy` method signals that the related certificate is available in a repository that is known and accessible to the relying party. The semantics of this method are left out of scope, but applications using this method MUST define the lookup semantics.

### byOther

The `byOther` method acts as an extensibility point for adding additional methods in the future.
A new `byOther` method MUST by accompanied by a specification of its wire format and interaction
with the `signatureAlgorithm`, `publicKeyAlgorithm`, and `certHash` fields of `RelatedCertificateDescriptor`.

## Signature Algorithm and Public Key Algorithm fields

The `signatureAlgorithm` and `publicKeyAlgorithm` is to allow an application that has rejected the Current Certificate because either the signature or public key algorithm is unrecognized or violates its policy to instead retrieve an acceptable Referenced Certificate.

If present, the `signatureAlgorithm` MUST match the `signatureAlgorithm` field in the Referenced Certificate.

If present, the `publicKeyAlgorithm` MUST match the `subjectPublicKeyInfo.algorithm` field in the Referenced Certificate.


## certHash

The `certHash` field is intended primarily as a lookup value for finding the Referenced Certificate in a repository indexed by certificate hash. When present, it SHOULD also be used to confirm that the correct certificate was retrieved by hashing the retrieved certificate and comparing the hash value. However, it SHOULD NOT be considered a security mechanism because, by itself, it does not convey any intention about why or for what purpose the two certificates are related.

The `certHash` field uses the `RelatedCertificate` structure, which is defined in {{!RFC9763}} and simply contains the hash of a certificate.
Recall its definition:

~~~
RelatedCertificate ::= SEQUENCE {
  hashAlgorithm DigestAlgorithmIdentifier,
  hashValue     OCTET STRING }
~~~

Its semantics mirror those specified in {{!RFC9763}}, repeated here for convenience.

The `hashAlgorithm` field identifies the hash algorithm used to compute hashValue, which is the digest value obtained from hashing the entire Referenced Certificate.
If there is a hash algorithm explicitly indicated by the related certificate's signature OID (e.g., ecdsa-with-SHA512), that hash algorithm SHOULD also be used here.

Note that, unlike the `byUri` method, it is not possible to bi-directionally link two (or more) certificates via the `certHash` field.


# Certificate Discovery Self Location Access Method

This document defines a new `SubjectInfoAccessSyntax` access method `id-ad-certDiscoverySelfLocation` which is an OBJECT IDENTIFIER that indicates the `accessMethod` is for carrying a certificate discovery self-reference.
In other words, a certificate MAY carry its own URI as a way to further enhance discoverability and validate that the correct certificate was retrieved.

~~~
id-ad-certDiscoverySelfLocation OBJECT IDENTIFIER ::= { id-ad TBD4 }
~~~

The SubjectInfoAccessSyntax AccessDescription accessLocation MUST carry a GeneralName uniformResourceIdentifier.

This access method indicates the URI {{!RFC3986}} where the Current Certificate is located. Applications which have retrieved this certificate using a `byUri` method SHOULD extract this value from the retrieved certificate confirm that the correct certificate was retrieved.

A certificate MAY have any number of `certDiscoverySelfLocation` SIA `AccessDescriptions`.

# Expired, Revoked, or Untrusted Current Certificate {#unusable-current-certificate}

In the case that the Current Certificate is unusable, for example because it is expired, revoked, does not chain to a trusted root, or for any other reason, the application MAY still follow the `RelatedCertificateDescriptor` to see if this yields a valid and usable certificate.

This provides great flexibility in error-recovery scenarios. In addition, this will allow for more pro-active migration to new infrastructures, knowing that applications will be able to follow `RelatedCertificateDescriptor`s to their preferred version of the certificate.

Since this is merely a mechanism for discovering the existence of the Referenced Certificate, doing so from an untrusted certificate does not pose security issues.

# Certification Path of the Referenced Certificate {#referenced-certificate-path}

The Referenced Certificate does not need to be issued by the same CA as the Current Certificate. It has its own certification path. That path is validated independently of the certification path of the Current Certificate, as required in {{security-considerations}}. The reference from the Current Certificate does not make the Current Certificate or its issuer part of the certification path of the Referenced Certificate.

A relying party may need additional CA certificates to build the certification path of the Referenced Certificate. It can obtain them in the usual ways. For example, it can follow the caIssuers access method in the Authority Information Access extension of the Referenced Certificate, as described in Section 4.2.2.1 of {{RFC5280}}. It can also use certificates that it already has or that the protocol provides.

This document does not specify how protocols convey the Referenced Certificate or its certification path. Some protocols carry a single ordered list of certificates. For example, in TLS 1.3 the first certificate in the list is the certificate of the sender, and each following certificate is expected to certify the one before it (see Section 4.5.1 of {{?RFC9846}}). Adding a second certification path to such a list can break path builders that rely on this order. Protocol designers and implementers who use the mechanism in this document need to consider how their protocol conveys more than one certification path.

# Certificate Issuance {#certificate-issuance}

In some cases, the issuance of a certificate that contains a `RelatedCertificateDescriptor` may require modifications to the enrollment flow. For example, a subscriber may submit a pair of certification requests for the simultaneous issuance of certificates that reference each other. Alternatively, a subscriber may indicate during enrollment which existing certificate is the Referenced Certificate. In that case, the CA may require proof of possession of the private key of the Referenced Certificate. If the Referenced Certificate is a signature certificate, the statement of possession defined in {{?RFC9883}} can serve this purpose. The CA may also require consent to the reference, signed with that private key. These are matters of CA policy. Modifications to enrollment protocols to support them are out of scope for this document.


# Security Considerations {#security-considerations}

Retrieval of the Referenced Certificate is not sufficient to consider the Referenced Certificate trustworthy. The certification path validation algorithm as defined in section 6 of {{RFC5280}} MUST be performed for the Referenced Certificate. A reference from a `RelatedCertificateDescriptor`, even in the presence of a `certHash` does not imply any form of endorsement or hierarchical relationship between the two certificates unless the mechanism in this draft is augmented with additional X.509v3 extensions or policies that specify those semantics.

A reference does not show that the subscriber holds the private key of the Referenced Certificate, unless CA policy requires such proof at issuance (see {{certificate-issuance}}).

The use of the self-reference can be used to provide a subject binding between the Current and Referenced Certificates even if their other data such as subject name or public key do not match. However, the procedure for validating subject equivalence MUST be defined by policy and be consistent with the policies of the issuing CA. As a result, validation of subject equivalence is out of scope of this document.

The Referenced Certificate may also have a certDiscovery access method. In order to avoid cyclic loops or infinite chaining, leading to denial-of-service scenarios, the validator SHOULD employ a maximum depth or cycle-detection algorithm.

The same security considerations for `caIssuers` access method outlined in {{RFC5280}} applies to the certDiscovery access method. In order to avoid recursive certificate validations which involve online revocation checking, untrusted transport protocols (such as plaintext HTTP) are commonly used for serving certificate files. While the use of such protocols avoids issues with recursive certification path validations and associated online revocation checking, it also enables an attacker to tamper with data and perform substitution attacks. Applications retrieving certificates using the mechanism specified in this document MUST treat downloaded certificate data as untrusted and perform requisite checks to ensure that the downloaded data is not malicious.

Typically, it is unsafe to use any content from a certificate that is expired, revoked, or whose signature cannot be validated. The `RelatedCertificateDescriptor` extension is an exception to this rule since it is intended to bridge across these exact types of failure scenarios and is merely making the application aware of the existence of a Referenced Certificate. Once retrieved, the Referenced Certificate SHOULD be validated independently as if it had been provided as the Current Certificate. However, applications MAY refuse to retrieve URIs from an untrusted, or, to a lesser extent, revoked certificate. In most cases, a `RelatedCertificateDescriptor` URI asserted by the CA at issuance time will remain valid for the lifetime of the certificate, unless an incorrect URI is the reason for revocation, or the certificate was forged by a malicious actor for the explicit purpose of getting a victim application to fetch the malicious URI.

This specification does not provide a mechanism for identifying the purpose of the cross-reference between certificates. The implied purpose is fallback redundancy. If the purpose is security-related, for example a pair of certificates are only to be used together in a two-certificate protocol, or their revocation status is intertwined as is the case when a signing certificate signs a Certificate Signing Request (CSR) for an encryption certificate, then the CA SHOULD add an additional extension or policy OID to the certificates to further constrain verifier handling.

# IANA Considerations

## Module Identifier

IANA is requested to add the following entry in the "SMI Security for PKIX Module Identifier" (1.3.6.1.5.5.7.0) registry:

| Decimal | Description          | References |
| ------- | -------------------- | ---------- |
| TBD1    | id-mod-CertDiscovery | [this-RFC] |

## Access Descriptor

IANA is requested to add the following entry in the "SMI Security for PKIX Access Descriptor" (1.3.6.1.5.5.7.48) registry:

| Decimal | Description          | References |
| ------- | -------------------- | ---------- |
| TBD2    | id-ad-certDiscovery  | [this-RFC] |
| TBD4    | id-ad-certDiscoverySelfLocation | [this-RFC] |

## Other Name Form

IANA is requested to add the following entry in the "SMI Security for PKIX Other Name Forms" (1.3.6.1.5.5.7.8) registry:

| Decimal | Description                        | References |
| ------- | ---------------------------------- | ---------- |
| TBD3    | id-on-relatedCertificateDescriptor | [this-RFC] |

--- back

# Acknowledgments
{:numbered="false"}

Thank you to Russ Housley, Michael StJohns, Daniel Van Geest, Alex Railean, Sarat Ginjupalli, and Suzanne Wibada for reviewing the document and providing comments.

# Appendix A. ASN.1 Module
{:numbered="false"}

The following ASN.1 module provides the complete definition of the Certificate Discovery access descriptor.

~~~
CertDiscovery { iso(1) identified-organization(3) dod(6) internet(1)
   security(5) mechanisms(5) pkix(7) id-mod(0) id-mod-CertDiscovery(TBD) }

   DEFINITIONS EXPLICIT TAGS ::=

   BEGIN

   -- EXPORTS ALL --

   IMPORTS
    OTHER-NAME
    FROM PKIX1Implicit-2009
      { iso(1) identified-organization(3) dod(6) internet(1) security(5)
      mechanisms(5) pkix(7) id-mod(0) id-mod-pkix1-implicit-02(59) }

    id-pkix, id-ad, Certificate
    FROM PKIX1Explicit-2009
      { iso(1) identified-organization(3) dod(6) internet(1) security(5)
      mechanisms(5) pkix(7) id-mod(0) id-mod-pkix1-explicit-02(51) }

    AlgorithmIdentifier{}, SIGNATURE-ALGORITHM, PUBLIC-KEY
    FROM AlgorithmInformation-2009
      { iso(1) identified-organization(3) dod(6) internet(1) security(5)
      mechanisms(5) pkix(7) id-mod(0)
      id-mod-algorithmInformation-02(58) }

    RelatedCertificate
    FROM RelatedCertificate
      { iso(1) identified-organization(3) dod(6)
       internet(1) security(5) mechanisms(5) pkix(7) id-mod(0)
     id-mod-related-cert-2023(115)} ;

   id-ad-certDiscovery OBJECT IDENTIFIER ::= { id-ad TBD2 }

   -- Other Name OID Arc --

   id-on OBJECT IDENTIFIER ::= { id-pkix 8 }

   -- Certificate Discovery Access Descriptor --

   id-on-relatedCertificateDescriptor OBJECT IDENTIFIER ::= { id-on TBD3 }

   -- Always encode as a GeneralName uniform resource identifier (URI)
   id-ad-certDiscoverySelfLocation OBJECT IDENTIFIER ::= { id-ad TBD4 }

   on-RelatedCertificateDescriptor OTHER-NAME ::= {
      RelatedCertificateDescriptor IDENTIFIED BY id-on-relatedCertificateDescriptor
   }

   RelatedCertificateDescriptor ::= SEQUENCE {
     method CertDiscoveryMethod,
     signatureAlgorithm [0] AlgorithmIdentifier{SIGNATURE-ALGORITHM, {...}}
                            OPTIONAL,
     publicKeyAlgorithm [1] AlgorithmIdentifier{PUBLIC-KEY, {...}} OPTIONAL,
     certHash [2] RelatedCertificate OPTIONAL
   } (WITH COMPONENTS { method (WITH COMPONENTS { byInclusion PRESENT }),
                        signatureAlgorithm ABSENT,
                        publicKeyAlgorithm ABSENT,
                        certHash ABSENT } |
      WITH COMPONENTS { ...,
                        method (WITH COMPONENTS { ..., byInclusion ABSENT }) })

   -- RelatedCertificate is defined in RFC 9763

   CertDiscoveryMethod ::= CHOICE {
     byUri IA5String,
     byInclusion Certificate,
     byLocalPolicy NULL,
     byOther [0] INSTANCE OF OTHER-DISCOVERY-METHOD
   }

   OTHER-DISCOVERY-METHOD ::= TYPE-IDENTIFIER

   END
~~~
