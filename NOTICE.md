# Notice

HankoSign is an independent PHP implementation for normal shared web hosting, informed by the
source code and feature set of SignuDoc (https://github.com/NYLLON-SOFTWARE/SignuDoc),
Copyright (c) 2026 Nyllon Software, MIT License. The original SignuDoc licence
text applies to that project; HankoSign's own code is also MIT licensed.

HankoSign is not affiliated with, endorsed by, or connected to DocuSign, Inc.
or to Nyllon Software / SignuDoc. "DocuSign" is a trademark of DocuSign, Inc.

Bundled libraries keep their own licences: FPDF 1.86
(vendor/fpdf/license.txt), FPDI (vendor/fpdi/LICENSE.txt, Setasign) and
PDF.js 3.11.174 (assets/pdfjs/LICENSE, Apache License 2.0, Mozilla),
used only in the signer's browser to render the document they were
sent. Its bundled standard fonts and character maps keep the licences
beside them in assets/pdfjs/. No document is sent to any third party
for rendering.

The bundled Inter variable font (fonts/inter-variable.woff2, latin subset)
is licensed under the SIL Open Font License 1.1 (fonts/OFL-inter.txt),
Copyright (c) The Inter Project Authors (https://rsms.me/inter/).

Bundled signature fonts in fonts/ are licensed under the SIL Open Font
License 1.1 (licence text beside each font): Caveat, Dancing Script,
Great Vibes and Sacramento. They are used only to render a signer's own
typed signature in the style the signer chooses.

This software records simple electronic signatures. An optional PAdES-style
seal can be enabled in config, but a self-signed seal is tamper-evidence
only and is not trusted by Adobe or other readers; trusted display requires
a paid, identity-vetted document-signing certificate, and qualified
signatures (QES/eIDAS) require a Qualified Trust Service Provider account.
Neither is provided by this software alone, and it is not legal advice.

Phase 5 form filling adapts the tap-detection approach of Form Filler
(https://github.com/rajmans123-netizen/form-filler), Copyright (c) 2026
Raj Tries, MIT License. Adapted files carry a header attribution; no
Form Filler name or branding is used in the HankoSign interface. The
full licence text:

MIT License

Copyright (c) 2026 Raj Tries

Permission is hereby granted, free of charge, to any person obtaining a copy
of this software and associated documentation files (the "Software"), to deal
in the Software without restriction, including without limitation the rights
to use, copy, modify, merge, publish, distribute, sublicense, and/or sell
copies of the Software, and to permit persons to whom the Software is
furnished to do so, subject to the following conditions:

The above copyright notice and this permission notice shall be included in all
copies or substantial portions of the Software.

THE SOFTWARE IS PROVIDED "AS IS", WITHOUT WARRANTY OF ANY KIND, EXPRESS OR
IMPLIED, INCLUDING BUT NOT LIMITED TO THE WARRANTIES OF MERCHANTABILITY,
FITNESS FOR A PARTICULAR PURPOSE AND NONINFRINGEMENT. IN NO EVENT SHALL THE
AUTHORS OR COPYRIGHT HOLDERS BE LIABLE FOR ANY CLAIM, DAMAGES OR OTHER
LIABILITY, WHETHER IN AN ACTION OF CONTRACT, TORT OR OTHERWISE, ARISING FROM,
OUT OF OR IN CONNECTION WITH THE SOFTWARE OR THE USE OR OTHER DEALINGS IN THE
SOFTWARE.

Phase 5 also bundles pdf-lib 1.17.1 (assets/pdflib/, licence file beside
it), Copyright (c) 2019 Andrew Dillon, MIT License, used only in the
user's browser to write filled items into their own PDF on their device.
The full licence text:

MIT License

Copyright (c) 2019 Andrew Dillon

Permission is hereby granted, free of charge, to any person obtaining a copy
of this software and associated documentation files (the "Software"), to deal
in the Software without restriction, including without limitation the rights
to use, copy, modify, merge, publish, distribute, sublicense, and/or sell
copies of the Software, and to permit persons to whom the Software is
furnished to do so, subject to the following conditions:

The above copyright notice and this permission notice shall be included in all
copies or substantial portions of the Software.

THE SOFTWARE IS PROVIDED "AS IS", WITHOUT WARRANTY OF ANY KIND, EXPRESS OR
IMPLIED, INCLUDING BUT NOT LIMITED TO THE WARRANTIES OF MERCHANTABILITY,
FITNESS FOR A PARTICULAR PURPOSE AND NONINFRINGEMENT. IN NO EVENT SHALL THE
AUTHORS OR COPYRIGHT HOLDERS BE LIABLE FOR ANY CLAIM, DAMAGES OR OTHER
LIABILITY, WHETHER IN AN ACTION OF CONTRACT, TORT OR OTHERWISE, ARISING FROM,
OUT OF OR IN CONNECTION WITH THE SOFTWARE OR THE USE OR OTHER DEALINGS IN THE
SOFTWARE.
