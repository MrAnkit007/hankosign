# Notice

HankoSign is an independent PHP implementation for normal shared web hosting, informed by the
source code and feature set of SignuDoc (https://github.com/NYLLON-SOFTWARE/SignuDoc),
Copyright (c) 2026 Nyllon Software, MIT License. The original SignuDoc licence
text applies to that project; HankoSign's own code is also MIT licensed.

HankoSign is not affiliated with, endorsed by, or connected to DocuSign, Inc.
or to Nyllon Software / SignuDoc. "DocuSign" is a trademark of DocuSign, Inc.

Bundled libraries keep their own licences: FPDF 1.86
(vendor/fpdf/license.txt) and FPDI (vendor/fpdi/LICENSE.txt, Setasign).

This software records simple electronic signatures. An optional PAdES-style
seal can be enabled in config, but a self-signed seal is tamper-evidence
only and is not trusted by Adobe or other readers; trusted display requires
a paid, identity-vetted document-signing certificate, and qualified
signatures (QES/eIDAS) require a Qualified Trust Service Provider account.
Neither is provided by this software alone, and it is not legal advice.
