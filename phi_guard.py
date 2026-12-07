"""phi_guard.py -- keep subject data and PHI out of the shared RAG corpus.

Why this exists as code and not just as a rule in a text file
-------------------------------------------------------------
The RAG store is a plaintext, append-only, MULTI-USER corpus that every machine
tails and routinely searches back into model context. A record written once is
copied into every contributor's index and re-appears in future conversations.
That makes an accidental paste of subject data the one mistake this workspace
cannot take back -- and the risk is live here specifically because the same
server family ships XNAT and LONI clients that download real subject scans and
real session metadata.

Where the rules come from
-------------------------
The refused set is not invented here. It is the HIPAA Privacy Rule as summarised
in the HHS OCR "Summary of the HIPAA Privacy Rule" (25 pp., last revised 05/03),
the copy this was written against being identified by content rather than by a
path on one machine -- sha256
5d9b0ed5336cecffd0ab569d2315f5b6de6db0eff644f7b91dfcc6454a490111:

  * Endnote 15 / 45 CFR 164.514(b)(2) -- the 18 Safe Harbor identifier
    categories (A)-(R) that must ALL be removed. Implemented as
    SAFE_HARBOR_CATEGORIES, with the category letter cited on each rule.
  * The same endnote's closing clause -- no actual knowledge that the residual
    information could identify someone. That is a combination property, so it is
    checked as one (_QUASI_IDENTIFIERS), not as another identifier pattern.
  * Endnote 43 / 45 CFR 164.514(e) -- the limited data set. NOT shareable here:
    it may keep dates and city/State/ZIP, but only under a signed data use
    agreement, and a folder every machine tails cannot bind a recipient to one.
  * Endnote 47 / 45 CFR 164.501 and 164.508(a)(2) -- psychotherapy notes need
    authorization even for treatment, payment and operations, so no permitted-use
    theory carries them into a shared corpus.
  * p12 -- authorization is required for marketing, and for disclosure in
    exchange for direct or indirect remuneration.
  * p5 -- a business associate needs a written agreement, and a covered entity
    "may not contractually authorize its business associate to make any use or
    disclosure ... that would violate the Rule." Every other contributor's
    machine is exactly that: a recipient of our writes with no agreement, no
    sanctions, and no way to un-send one. That is the reason this is a refusal
    rather than a warning.
  * p6 -- "there are no restrictions on the use or disclosure of de-identified
    health information." This is the permission half, and it is why _ALLOW and
    the must-pass fixtures exist: get the identifier list exactly right and
    ordinary research text is clearly free to travel.

What counts, per the intended use of the corpus
-----------------------------------------------
The corpus is for knowledge: methods, decisions, ideas, experiences, rules,
successes, failures, and the figures that go with them. Numbers about a study are
knowledge. Data about an identifiable human subject is not.

So the detector refuses subject-level and HIPAA-identifier content, and it
deliberately does NOT refuse what a neuroimaging corpus needs and would be
useless without -- see _ALLOW and the must-pass half of selftest():

    allowed   sub-01, sub-P123, ses-baseline, sub-017/ses-followup/anat/...
              MNI coordinates  x=-24, y=-52, z=-8   (-24, -52, -8)
              p=0.001, t(34)=2.13, n=42, d=0.55, F(2,60)=3.9
              vertex 118234, fsaverage, lh.white, lh.face, parcel ids
              sha256 digests and docref://<sha256> pointers
              aggregate ages ("mean age 24.3, SD 3.1"), sample sizes
              "age 90 or older", 3-digit ZIP, year-only dates, provider NPI
              engineering timestamps (2026-12-03T14:02:11Z)

    refused   the Safe Harbor categories: names, street address, city/county
              labels, 5-digit ZIP, geocodes, month-and-day dates tied to a
              person, ages over 89, telephone, fax, subject email, SSN, MRN,
              accession, PatientID/PatientName and other DICOM identity headers,
              health plan beneficiary numbers, account numbers, license and
              certificate numbers, vehicle and device identifiers, subject URLs,
              IP addresses near subject language, biometric templates, full-face
              images and non-defaced structural volumes, and any other unique
              code -- plus per-subject tables, HGVS variants, clinical-note
              headings, radiology Findings/Impression narratives, psychotherapy
              notes, and subject data offered for marketing or sale.

Two tiers, because a noisy guard is a disabled guard
----------------------------------------------------
    refuse    PHI or subject data. The write does not happen. There is no
              per-call override parameter, deliberately: an override flag is the
              argument passed the first time a call is inconvenient, which makes
              it equivalent to having no guard. A specific rule can be turned off
              only in configuration, so the decision leaves a visible trace.

    advisory  Ordinary PII that is not subject data -- an author email in a
              vendored README, a maintainer's name. Reported so it is visible,
              not blocked, because refusing every third-party doc carrying a
              contact address would push people to switch the whole guard off,
              and the thing actually worth stopping is the PHI.

Evidence is masked. A guard that echoes what it found has copied the PHI into an
error string, a tool result and a model context -- the leak it exists to prevent.
Callers get the rule id, the field, and a redacted shape.

This is a heuristic tripwire, not a compliance instrument
---------------------------------------------------------
It matches patterns. It cannot read. "The participant, a retired teacher from
Springfield, was admitted the week after her husband's funeral" is unmistakably
PHI to a human and invisible to every rule here. Nothing about a clean verdict
means a record is safe to share; it means no known identifier shape was found.
The rule that actually protects subjects is not pasting their data at all, and
this module catches slips rather than licensing the paste.
"""
import re
import unicodedata

GUARD_VERSION = "3"   # v2 = the HIPAA Safe Harbor categories A-R, the
                      # contextual escalations, and the actual-knowledge check.
                      # v3 = the obfuscation pass: zero-width and format
                      # characters stripped, fullwidth and non-ASCII digits
                      # folded to ASCII, and identifier digit-groups matched
                      # with their separators swapped. v3 exists because a guard
                      # that matches only the canonical spelling refuses the
                      # paste someone typed carefully and passes the identical
                      # value where they hit the space bar instead of a dash --
                      # which is a spelling check, not a guard.


# ---------------------------------------------------------------------------
# Refused: HIPAA identifiers and subject-level data.
# Each rule is (id, pattern, description). Patterns MATCH PHI; none contain it.
# ---------------------------------------------------------------------------
_REFUSE = [
    ("ssn",
     r"\b\d{3}-\d{2}-\d{4}\b",
     "Social Security Number shape (NNN-NN-NNNN)"),

    ("ssn_loose",
     r"(?i)\b(?:social\s+security|social\s+sec|ssn)\b\D{0,15}\d{9}\b",
     "nine digits named as a social security number"),

    # --- v3. These are NOT new categories of PHI. They are the two shapes
    # already refused above, written with a space, a dot or a backslash where a
    # dash belongs. Each was a measured miss in the 2026-12-06 red-team pass:
    # the dashed form was refused and this form was accepted, in the same run,
    # over the same value. The group widths are exact and the trailing (?!\d)
    # is what keeps a thousands-separated "1 234 567" (3-3-3), an IP address and
    # an MNI coordinate out of the net -- all three are in the must-pass list.
    ("ssn_spaced",
     r"(?<!\d)\d{3}[ .\\]\d{2}[ .\\]\d{4}(?!\d)",
     "a nine-digit identifier in 3-2-4 groups written with space, dot or "
     "backslash separators instead of dashes"),

    ("telephone_spaced",
     r"(?<!\d)\(?\d{3}\)?[ \\]\d{3}[ \\]\d{4}(?!\d)",
     "a ten-digit number in 3-3-4 groups written with spaces or backslashes, "
     "the telephone shape with the separators swapped out"),

    ("dob_bare_full_date",
     # dob_or_dod needs the word DOB or "born ON". "the participant was born
     # 1948-03-11" carries a full date of birth and neither, and a full date is
     # a Safe Harbor identifier (category C) whether or not somebody labelled it.
     r"(?i)\bborn\b(?:\s+(?:on|in))?\s*[:=]?\s*"
     r"(?:\d{1,4}[-/.]\d{1,2}[-/.]\d{1,4}"
     r"|(?:jan|feb|mar|apr|may|jun|jul|aug|sep|oct|nov|dec)[a-z]*\.?\s+\d{1,2},?"
     r"\s+(?:19|20)\d{2}"
     r"|\d{1,2}\s+(?:jan|feb|mar|apr|may|jun|jul|aug|sep|oct|nov|dec)[a-z]*\.?,?"
     r"\s+(?:19|20)\d{2})",
     "a full date of birth stated after 'born' with no DOB label present"),

    ("dob_written_out_with_subject",
     # Deliberately narrower than the birth-year rule: no pronouns. "he said the
     # release shipped on March 11, 2019" is an engineering note, and a rule that
     # refuses it is a rule that gets switched off. A named clinical role beside
     # a written-out full date is not ambiguous.
     r"(?i)\b(?:patient|participant|subject|child|infant|mother|father|volunteer)"
     r"\b\D{0,60}?(?:january|february|march|april|may|june|july|august|"
     r"september|october|november|december)\s+\d{1,2},?\s+(?:19|20)\d{2}\b",
     "a written-out full date next to a single-person clinical role word"),

    ("mrn_or_accession",
     r"(?i)\b(?:mrn|medical\s+record\s*(?:no|number|#)?|"
     r"chart\s*(?:no|number|#)|accession\s*(?:no|number|#)?|uhcn|"
     r"hospital\s*id|patient\s*id|subject\s*id|participant\s*id|case\s*id)"
     r"\b\s*[:=]\s*[A-Za-z0-9][A-Za-z0-9_-]{2,}",
     "a medical-record, chart, accession or patient/subject identifier with an "
     "explicit value"),

    ("dicom_identity_tag",
     r"(?i)\b(?:PatientID|PatientName|PatientBirthDate|PatientAge|PatientSex|"
     r"OtherPatientIDs|OtherPatientNames|AccessionNumber|StudyID|"
     r"StudyInstanceUID|SeriesInstanceUID|SOPInstanceUID|"
     r"PhysicianOfRecord|ReferringPhysicianName|RequestingPhysician|"
     r"InstitutionName|OperatorsName)\b\s*[=:]\s*\S",
     "a DICOM identity header written out with a value"),

    ("dob_or_dod",
     r"(?i)\b(?:dob|d\.o\.b|date\s+of\s+birth|birth\s*date|born\s+on|"
     r"dod|date\s+of\s+death|died\s+on|deceased\s+on)\b\D{0,15}"
     r"\d{1,4}[-/.]\d{1,2}[-/.]\d{1,4}",
     "a date of birth or death"),

    ("birth_year_with_subject",
     r"(?i)\b(?:patient|participant|subject|case|child|infant|mother)\b"
     r"\D{0,40}\bborn\b\D{0,20}\b(?:19|20)\d{2}\b",
     "a birth year tied to a patient, participant or subject"),

    ("telephone",
     r"(?<!\d)(?:\+?1[-. ])?\(?\d{3}\)?[-.]\d{3}[-.]\d{4}(?!\d)",
     "telephone number shape with separators"),

    ("street_address",
     r"(?i)\b\d{1,6}\s+[A-Z][A-Za-z.\-]+\s+"
     r"(?:[A-Za-z.\-]+\s+){0,3}"
     r"(?:st|street|ave|avenue|blvd|road|rd|lane|ln|dr|drive|ct|court|way|"
     r"pkwy|parkway|ter|terrace|cir|circle|pl|place|hwy|highway|apartment|"
     r"apt|suite|ste|unit)\b\.?",
     "a street address"),

    ("age_over_89",
     r"(?i)\b(?:9\d|1[01]\d|12\d)\s*(?:-|\s)?(?:year[- ]?old|y/?o\.?|"
     r"years\s+old)\b",
     "an age over 89, which HIPAA requires be aggregated rather than stated"),

    ("named_subject",
     r"(?i)\b(?:patient|participant|subject|case|child|baby)\s+"
     r"(?:named|called|identified\s+as)\s+[A-Z][a-z]{1,14}\s+[A-Z][a-z]{1,14}\b",
     "a person's name given next to a patient/participant/subject label"),

    ("email_in_subject_context",
     r"(?i)\b(?:patient|participant|subject|case|contact\s+person|guardian|"
     r"parent|next\s+of\s+kin)\b\D{0,40}"
     r"[A-Za-z0-9._%+-]+@[A-Za-z0-9.-]+\.[A-Za-z]{2,}",
     "an email address tied to a patient, participant or contact person"),

    ("per_subject_data_table",
     r"(?im)^\s*\|?\s*(?:subject|participant|patient|pt|sub)[ _-]?id\b"
     r"[^\n]{0,60}\|",
     "a table with a per-subject identifier column"),

    ("record_id_column",
     r"(?im)^\s*\|?\s*(?:mrn|accession|hospital\s*id|study\s*id|chart)\b"
     r"\s*\|",
     "a column labelled as a hospital, study, chart or record identifier"),

    ("genomic_variant",
     r"\b(?:NM_|NR_|NC_)\d{1,6}(?:\.\d+)?\s*:\s*[cgtn]\.\d+",
     "a genomic reference-sequence variant in HGVS form"),

    ("genome_assembly_header",
     r"(?im)^>\s*(?:hg\d{2}|GRCh\d{2}|hs[0-9]{5,})",
     "a genome assembly record header"),

    ("clinical_note_heading",
     r"(?i)\b(?:admission\s+date|discharge\s+(?:date|dx)|chief\s+complaint|"
     r"history\s+of\s+present\s+illness|\bHPI\b|review\s+of\s+systems|"
     r"physical\s+examination\s+findings|ddx)\b",
     "the heading of a clinical note or radiology report"),

    ("radiology_narrative",
     r"(?i)\b(?:findings\s*:|impression\s*:)[\s\S]{40,}?"
     r"\b(?:no\s+acute|unremarkable|within\s+normal\s+limits|mild\s|"
     r"moderate\s+|severe\s+|atrophy|lesion|infarct|hemorrhage)\b",
     "a radiology-style Findings/Impression narrative"),

    ("icd_style_code",
     r"(?i)\b(?:icd[- ]?(?:10|11)[-_ ]?[cm]?|dx|diagnosis|diagnosed\s+as)"
     r"\s*[:=]?\s*[A-TV-Z]\d{2}(?:\.\d{1,4})?\b",
     "an ICD-style diagnosis code"),

    ("condition_with_relationship",
     # Deliberately keyed on a RELATIONSHIP, not on "patient"/"subject".
     # "My mother was diagnosed with X" is a disclosure about one identifiable
     # person. "Patients with X were excluded (n=4)" is a methods sentence about
     # a cohort, which is exactly the knowledge this corpus is meant to hold, so
     # matching the role word here would refuse ordinary study descriptions.
     r"(?i)\b(?:my|his|her|their|the|a|one)\s+(?:mother|father|sister|brother|"
     r"husband|wife|spouse|widow|parent|sibling|son|daughter)['’]?\s*"
     r"(?:was|were|has|have|had|is|are|tested|diagnosed)?\D{0,50}"
     r"(?:diagnosed\s+with|biopsy|chemotherapy|radiation\s+therapy|\bHIV\b|"
     r"hepatitis\s+[bc]\b|alzheimer|dementia|schi?zophren|bipolar|"
     r"Huntington|Parkinson)",
     "a clinical condition disclosed about a specific person's relative"),

    ("condition_before_relationship",
     r"(?i)\b(?:diagnosed\s+with|biopsy|chemotherapy|radiation\s+therapy|"
     r"\bHIV\b|hepatitis\s+[bc]\b|alzheimer|dementia|schi?zophren|bipolar|"
     r"Huntington|Parkinson)\b\D{0,50}"
     r"\b(?:my|his|her|their|the)\s+(?:mother|father|sister|brother|husband|"
     r"wife|spouse|widow|parent|sibling|son|daughter)\b",
     "a clinical condition disclosed about a specific person's relative"),

    # --- Safe Harbor identifiers, 45 CFR 164.514(b)(2) as listed in endnote 15
    # of the OCR Privacy Rule Summary. The category letter is cited per rule so a
    # reader can check each one against the source instead of trusting this file.

    ("fax_number",  # (E)
     # {0,24} because real phrasings put words between the label and the number:
     # "fax the report to 212-555-0177" has fifteen characters of prose in the
     # gap, and a tighter window silently misses the common wording.
     r"(?i)\b(?:fax|facsimile)\b\D{0,24}(?:number|#|no\.?)?\s*[:=]?\s*"
     r"(?<!\d)(?:\+?1[-. ])?\(?\d{3}\)?[-.]\d{3}[-.]\d{4}(?!\d)",
     "a fax number (Safe Harbor category E)"),

    ("health_plan_beneficiary_number",  # (I)
     # Every qualifier here is insurance-specific. The bare words "plan", "group"
     # and "policy" were removed after a corpus sweep matched "plan_id_..." in an
     # engineering document: in software, a plan is a project plan, a policy is an
     # access policy and a group number is a regex capture group. None of those
     # are Safe Harbor category I, and refusing them costs the guard its credibility.
     r"(?i)\b(?:health\s+plan|medical\s+plan|insurance(?:\s+plan)?|medicare"
     r"|medicaid|member|beneficiary|subscriber|policyholder|insurer)"
     r"\s*(?:id|number|#|no\.)\s*[:=]?\s*[A-Za-z0-9-]{5,}",
     "a health plan beneficiary, member or policy number (Safe Harbor I)"),

    ("account_number_named",  # (J)
     r"(?i)\b(?:bank|checking|savings|deposit|credit|debit|billing|payment|"
     r"financial|account)\s*(?:acct|account|number|#|no\.)\s*[:=]?\s*"
     r"[A-Za-z0-9-]{6,}",
     "an account number named as such (Safe Harbor J)"),

    ("license_or_certificate_number",  # (K)
     # Deliberately does NOT match a bare "id number": that would catch session
     # ids, roi ids and every other identifier in an engineering note. The Safe
     # Harbor category is a government or professional credential number, so the
     # rule requires the credential word, and the value must contain a digit so
     # an ordinary word after "license" cannot match.
     r"(?i)\b(?:driver'?s?|state|professional|nursing|medical|real\s+estate|"
     r"gun|pilot|commercial|concealed)\s+(?:licen[cs]e|dl)\b"
     r"(?:\s*(?:no|number|#|no\.))?\s*[:=]?\s*"
     r"(?=[A-Za-z0-9-]{6,}\b)(?=[A-Za-z0-9-]*\d)[A-Za-z0-9-]{6,}"
     r"|\b(?:licen[cs]e|passport|cert(?:ificate)?)\s*(?:no|number|#)\s*[:=]?\s*"
     r"(?=[A-Za-z0-9-]{5,}\b)(?=[A-Za-z0-9-]*\d)[A-Za-z0-9-]{5,}"
     r"|\b(?:social\s+security|ssn|tax\s+id|ein)\s*(?:no|number|#)?\s*[:=]\s*"
     r"[A-Z0-9-]{4,}",
     "a certificate or license number (Safe Harbor K)"),

    ("biometric_identifier",  # (P)
     # "fingerprint" written as one word is NOT matched here. In this corpus it
     # almost always means a hash -- a vector fingerprint, a config fingerprint,
     # "spoof a browser fingerprint" -- and the rules file that says so is itself
     # indexed into the corpus, so the guard would refuse its own documentation.
     # The spaced form and the explicit compounds are unambiguous. The bare word
     # is advisory on its own and escalates next to clinical language, below.
     r"(?i)\b(?:finger\s+print|palm\s*vein|iris\s*(?:scan|template)|"
     r"voice\s*(?:print|template|embedding)|"
     r"facial\s*(?:template|embedding|geometry)|biometric\s*(?:template|hash|"
     r"identifier|feature\s*vector))\b\s*[:=]?\s*[A-Za-z0-9+/=_-]{6,}",
     "a biometric identifier or template (Safe Harbor P)"),

    ("full_face_image_or_undefaced_mri",  # (Q)
     # The neuroimaging reading of (Q): a 3D structural volume keeps enough
     # surface geometry that the face can be reconstructed from it, so an
     # explicitly non-defaced scan is a full-face image in all but name.
     r"(?i)\b(?:full[- ]face\s+(?:photograph|photo|image|picture)|"
     r"mugshot|passport\s+photo|facial\s+photograph|"
     r"non[- ]?defaced|un[- ]?defaced|"
     r"face\s+(?:was\s+)?(?:preserved|intact|retained|left\s+in|"
     r"not\s+removed|unobstructed)|"
     r"defacing\s+(?:failed|skipped|omitted|not\s+performed|disabled)|"
     r"raw\s+t1\w*\s+(?:with|and)\s+face)",
     "a full-face image, or a structural volume whose face was not removed "
     "(Safe Harbor Q -- a 3D T1w permits facial reconstruction)"),

    ("psychotherapy_session_notes",
     # Endnote 47 / 45 CFR 164.501: notes documenting the contents of a private
     # counseling session, kept apart from the rest of the record. These need
     # authorization even for treatment, payment and operations, so no
     # permitted-use theory can carry them into a shared corpus.
     r"(?i)\b(?:psychotherapy\s+notes?|counseling\s+session\s+notes?|"
     r"therapy\s+session\s+notes?|"
     r"notes?\s+(?:from|of|documenting)\s+(?:a|the|my)\s+"
     r"(?:private|group|joint|family)?\s*(?:counseling|therapy|psychotherapy)"
     r"\s+session)",
     "psychotherapy or counseling session notes, which require authorization "
     "even for treatment, payment and health care operations"),

    ("phi_for_marketing_or_sale",
     # p12: authorization is required to use or disclose PHI for marketing, and
     # "sale" reaches disclosure for direct or indirect remuneration. Nothing in
     # a shared research corpus can amount to that authorization.
     r"(?i)\b(?:patient|participant|subject|client|member|subscriber|"
     r"enrollee|lead)\s+(?:list|data|records|information|details)\b"
     r"[^.]{0,80}\b(?:market|marketing|promot|advertis|campaign|sponsor|"
     r"remuneration|sell|sold|sale|monetiz|vendor|prospect)",
     "subject data offered for marketing or sale, which needs a specific "
     "authorization naming the remuneration"),

    ("geocode_of_residence",  # (B) equivalent geocodes
     r"(?i)\b(?:lat(?:itude)?|lon(?:g(?:itude)?)?|y|x)\s*[:=]\s*-?\d{1,3}\.\d{3,}"
     r"[^.]{0,40}\b(?:lon(?:g(?:itude)?)?|lat(?:itude)?|y|x)\s*[:=]\s*-?\d{1,3}\.\d{3,}"
     r"|\b(?:home|residence|geocode|geocoded|centroid|block\s+group|census\s+tract)"
     r"\b\D{0,12}-?\d{1,3}\.\d{3,}",
     "a precise geocode, which is a geographic subdivision smaller than a State "
     "(Safe Harbor B)"),

    ("postal_code_full",  # (B) ZIP below the 3-digit allowance
     # The label word is optional: "participant zip: 33139" and "ZIP 33139" are
     # the same disclosure. Exactly five digits is what makes it a refusal -- a
     # three-digit block stays advisory because Safe Harbor allows it.
     r"(?i)\b(?:zip|postal|postcode)\s*(?:code|#|no\.?|number)?\s*[:=]?\s*"
     r"(?<!\d)\d{5}(?:-\d{4})?(?!\d)",
     "a 5-digit or ZIP+4 postal code. Safe Harbor allows only the initial three "
     "digits, and only where that block holds more than 20,000 people"),

    ("exact_event_date_with_subject",  # (C)
     # (C) removes every date element except the year for dates directly related
     # to the individual -- birth, admission, discharge, death, and by the same
     # logic the scan or session date, which is what this corpus would carry.
     r"(?i)\b(?:patient|participant|subject|case|volunteer|decedent|individual)"
     r"\b\D{0,60}\b(?:scanned|enrolled|recruited|admitted|discharged|referred|"
     r"session|visit|collected|tested|surgery|operated|born|died)\b\D{0,30}"
     r"(?:\d{1,2}[/.-]\d{1,2}[/.-]\d{2,4}|"
     r"(?:Jan|Feb|Mar|Apr|May|Jun|Jul|Aug|Sep|Oct|Nov|Dec)\w*\s+\d{1,2},?\s+\d{4})",
     "a month-and-day event date tied to one individual. Only the year may "
     "survive de-identification (Safe Harbor C)"),
]

# ---------------------------------------------------------------------------
# Advisory: reported, not blocked. Ordinary PII that is not subject data.
# ---------------------------------------------------------------------------
_ADVISORY = [
    ("email_generic",
     r"[A-Za-z0-9._%+-]+@[A-Za-z0-9.-]+\.[A-Za-z]{2,}",
     "an email address (fine in a citation or maintainer line; strip it if the "
     "person is a study participant)"),

    ("fingerprint_term",
     r"(?i)\bfinger[\s-]?print(?:s|ing|ed)?\b",
     "the word fingerprint. In engineering text this is a hash of a file, a "
     "config or a vector space, and it is the dominant reading here. Reported, "
     "not blocked, and deliberately NOT escalated by context either: an "
     "escalation was tried and it refused a note explaining this rule. Only an "
     "explicit biometric compound carrying a value is a Safe Harbor P identifier"),

    ("card_like",
     r"(?<!\d)(?:\d[ -]?){13,19}(?!\d)",
     "a 13-19 digit run that could be a card or account number"),

    ("postal_code_stated",
     r"(?i)\b(?:zip|postal)\s*(?:code)?\s*[:=]?\s*\d{3}(?!\d)",
     "a stated 3-digit ZIP. Permitted by Safe Harbor only where that block "
     "holds more than 20,000 people, so it is reported, not refused"),

    ("ip_address",  # (O)
     r"(?<!\d)(?:\d{1,3}\.){3}\d{1,3}(?!\d)",
     "an IP address (Safe Harbor O). Advisory on its own because engineering "
     "logs carry them; it escalates to a refusal near subject language"),

    ("vehicle_identifier",
     r"(?i)\b(?:license\s+plate|plate\s*(?:no|number|#)|vehicle\s+id|"
     r"\bVIN\b|vehicle\s+identification\s+number)\b\s*[:=]?\s*[A-Z0-9-]{4,}",
     "a vehicle identifier or license plate (Safe Harbor L). Escalates to a "
     "refusal near subject language"),

    ("device_serial",
     r"(?i)\b(?:serial\s*(?:no|number|#)|device\s+id|implant\s+serial|"
     r"pacemaker\s+(?:id|serial)|stent\s+serial)\b\s*[:=]\s*[A-Z0-9-]{6,}",
     "a device identifier or serial number (Safe Harbor M). Escalates to a "
     "refusal near subject language"),
]


# ---------------------------------------------------------------------------
# Contextual escalation: an identifier that is ordinary in an engineering note
# becomes a subject identifier the moment it sits next to subject language.
#
# Safe Harbor removes these categories as identifiers OF THE INDIVIDUAL, and of
# their relatives, household members and employers. A device serial in a hardware
# bug report identifies a device; the same serial beside "patient" identifies a
# person who has an implant. The tier therefore cannot follow from the token
# alone, and a flat rule either blocks most engineering notes or misses the PHI.
#
# Proximity, not whole-document co-occurrence: a 40-page corpus dump that merely
# mentions "patient" once would otherwise escalate every serial in it.
# ---------------------------------------------------------------------------
_SUBJECT_LANGUAGE = re.compile(
    r"(?i)\b(?:patients?|participants?|subjects?|volunteers?|enrollees?|"
    r"beneficiaries|decedents?|next of kin|medical record|\bMRN\b|accession|"
    r"admission|discharge|diagnos\w*|biopsy|specimen|autopsy|implant|"
    r"pacemaker|stent|prosthesis|chart)\b")

# Why this set is clinical-only, measured rather than argued.
#
# An earlier version also admitted "case", "client", "resident", "subscriber" and
# "pt". Sweeping the real corpus with it produced 33 contextual refusals, of which
# 25 were driven by the single word "client" -- an HTTP client, an MCP client --
# sitting near a URL or an IP address in this project's own documentation. Zero of
# the 33 were subject data.
#
# That ratio is the whole argument. A guard that refuses ordinary engineering notes
# does not protect anyone: it trains the person writing the note to set
# rules_off, and then nothing is protected at all. Every word here names a human
# being in a clinical or legal record and has no routine software meaning.
#
# What this gives up is narrow. It only lowers the tier of tokens that are NOT
# identifiers on their own (an IP, a URL, a serial, a bare date). "the patient's
# IP 10.4.22.7" is still refused. "the workstation 10.4.22.7 dropped the mount"
# is not, and must not be. Direct identifiers do not depend on this set at all --
# an MRN, an SSN or a PatientID tag is refused wherever it appears.

_CONTEXT_WINDOW = 120

# (rule_id, identifier pattern, description[, context pattern])
_CONTEXT_ESCALATIONS = [
    ("exact_date_of_person",  # (C)
     # Proximity rather than a fixed sequence: "Participant 12 (MRN: 8847192)
     # was scanned on 03/11/2019" puts digits between the subject word and the
     # date, which a \D-limited sequence pattern cannot cross, and the date went
     # undetected until this was rewritten as a window check.
     re.compile(r"\b(?:0?[1-9]|1[0-2])[/.-](?:0?[1-9]|[12]\d|3[01])[/.-]"
                r"(?:19|20)\d{2}\b"
                r"|\b(?:19|20)\d{2}[-/.](?:0?[1-9]|1[0-2])[-/.]"
                r"(?:0?[1-9]|[12]\d|3[01])\b"
                r"|\b(?:January|February|March|April|May|June|July|August|"
                r"September|October|November|December)\s+\d{1,2},?\s+"
                r"(?:19|20)\d{2}\b"),
     "a full calendar date near clinical language. Safe Harbor C keeps only the "
     "year, so a full date must be reduced to its year"),
    ("ip_address_identifies_person",
     re.compile(r"(?<!\d)(?:\d{1,3}\.){3}\d{1,3}(?!\d)"),
     "an IP address next to subject language (Safe Harbor O)"),
    ("device_serial_of_person",
     re.compile(r"(?i)\b(?:serial\s*(?:no|number|#)|device\s+id|implant\s+serial|"
                r"pacemaker\s+(?:id|serial)|stent\s+serial)\b\s*[:=]?\s*[A-Z0-9-]{4,}"),
     "a device serial tied to an individual (Safe Harbor M)"),
    ("vehicle_identifier_of_person",
     re.compile(r"(?i)\b(?:license\s+plate|plate\s*(?:no|number|#)|vehicle\s+id|"
                r"\bVIN\b)\b\s*[:=]?\s*[A-Z0-9-]{4,}"),
     "a vehicle identifier tied to an individual (Safe Harbor L)"),
    ("account_number_of_person",
     re.compile(r"(?<!\d)(?:\d[ -]?){13,19}(?!\d)"),
     "an account-length digit run tied to an individual (Safe Harbor J)"),
    ("url_of_person",  # (N)
     re.compile(r"(?i)\bhttps?://\S+"),
     "a URL tied to an individual. Safe Harbor N removes URLs, and a "
     "subject-specific link is a direct identifier"),
    ("generic_code_of_person",  # (R)
     re.compile(r"(?i)\b(?:uid|guid|uuid|token|hash\s*id|study\s+id|protocol\s*id|"
                r"re-?identification\s+(?:key|code))\b\s*[:=]\s*[A-Za-z0-9-]{8,}"),
     "a unique code that could re-identify, which Safe Harbor R covers as "
     "\"any other unique identifying number, characteristic, or code\""),
]

# ---------------------------------------------------------------------------
# The "actual knowledge" prong, which no single-identifier rule can express.
#
# Endnote 15 closes with: after removing the listed identifiers the covered
# entity "may not have actual knowledge that the remaining information could be
# used alone or in combination with any other information to identify an
# individual." So a record with NO identifier in it can still be identifying.
# "Retired teacher, 87, in a county of 9,000, scanned in March 2019" names
# nobody and is still down to one person in the county.
#
# That is a combination property, so it is checked as one: count the distinct
# quasi-identifier classes present, refuse at three. Three is chosen because any
# two of these is ordinary methods prose -- "the Alzheimer group, n=12" carries a
# condition and a size and must not be refused -- while three narrows a cohort
# toward a person.
# ---------------------------------------------------------------------------
_QUASI_IDENTIFIERS = [
    # No lookbehind for "mean age 24.3": Python requires lookbehind to be
    # fixed-width, and (?:mean|median|range)\s is not, so the aggregate check is
    # done in code by _is_aggregate_age() rather than in the pattern.
    ("individual_age",
     re.compile(r"(?i)\b(?:aged?|age[d]?)\s+(?:[5-8]?\d|89)\b(?!\s*(?:-|to)\s*\d)")),
    ("individual_sex",
     re.compile(r"(?i)\b(?:a|the|one|this)\s+(?:male|female|man|woman)\s+"
                r"(?:patient|participant|subject|case|volunteer|veteran)\b"
                r"|\b(?:patient|participant|subject|case|volunteer)\b[^.\n]{0,25}"
                r"\b(?:was|is|was a|is a)\s+(?:male|female)\b")),
    ("occupation",
     re.compile(r"(?i)\b(?:retired|former|unemployed|self-employed)\s+"
                r"[a-z]{3,18}\b|\b(?:occupation|employer|job title)\s*[:=]")),
    ("rare_condition",
     re.compile(r"(?i)\b(?:Creutzfeldt|CJD|Huntington|progeria|Fabry|"
                r"Niemann[- ]Pick|Rett syndrome|Locked[- ]in|ALS\b|"
                r"X[- ]linked|ultra[- ]rare|orphan disease|"
                r"case report|single[- ]case study)\b")),
    ("sub_state_geography",
     re.compile(r"(?i)\b(?:city|town|county|township|village|precinct|"
                r"neighborhood|census tract)\b\s*[:=]"
                r"|\b(?:rural|remote)\s+(?:county|community|town|village)\b")),
    ("singleton_cohort",
     re.compile(r"(?i)\b(?:n\s*=\s*1\b|single\s+(?:participant|subject|case|"
                r"patient|site)|the\s+only\s+(?:participant|subject|case|"
                r"patient|site)|sole\s+(?:participant|subject|survivor)|"
                r"only\s+(?:one|1)\s+of\s+\d+)\b")),
    # Requires a full date or a spelled month. A bare M/D would read "dt=1.5" and
    # "1/2 tile" as a calendar date, and a rule that fires on arithmetic is a
    # rule that gets switched off.
    ("exact_month_day",
     re.compile(r"\b(?:0?[1-9]|1[0-2])[/.](?:0?[1-9]|[12]\d|3[01])"
                r"[/.](?:19|20)\d{2}\b"
                r"|\b(?:January|February|March|April|May|June|July|August|"
                r"September|October|November|December)\s+\d{1,2}\b")),
]

_AGGREGATE_MARKERS = ("mean", "median", "modal", "range", "sd", "std",
                      "group", "cohort", "sample", "average", "aged 90",
                      "age 90", "90 or older")


def _is_aggregate_age(body: str, start: int) -> bool:
    """True when an age mention is a cohort statistic rather than one person's.

    "mean age 24.3, SD 3.1" is the single most common sentence in a neuroimaging
    methods note. Counting it as an individual age would push ordinary papers
    over the combination threshold and make the guard the thing that has to go.
    """
    window = body[max(0, start - 18):start].lower()
    return any(marker in window for marker in _AGGREGATE_MARKERS)

# Distinct classes needed to refuse. Two is reported as advisory so a thin
# cohort is visible to a reader without blocking an ordinary methods sentence.
_QUASI_REFUSE_AT = 3
_QUASI_ADVISE_AT = 2

# ---------------------------------------------------------------------------
# Allow: spans that look identifier-ish but are ordinary study or engineering
# content. A match inside one of these is dropped rather than refused. Without
# this list the guard would reject most of a legitimate neuroimaging corpus, and
# a guard that is always wrong gets switched off -- which is the failure mode
# that ends with the PHI getting through.
# ---------------------------------------------------------------------------
_ALLOW = [
    # BIDS / pseudonymous participant labels: the field's convention for
    # talking about subjects without naming them.
    r"\bsub-[A-Za-z0-9][A-Za-z0-9-]*",
    r"\bses-[A-Za-z0-9][A-Za-z0-9-]*",
    r"\bsample-[A-Za-z0-9][A-Za-z0-9-]*",
    r"\btask-[A-Za-z0-9][A-Za-z0-9-]*",
    r"\bacq-[A-Za-z0-9][A-Za-z0-9-]*",
    r"\brec-[A-Za-z0-9][A-Za-z0-9-]*",
    r"\brun-\d+",
    r"\bdesc-[A-Za-z0-9][A-Za-z0-9-]*",
    r"\bear-\d+",
    # Coordinate systems and statistics.
    r"\b[xyz]\s*=\s*-?\d+(?:\.\d+)?",
    r"\(\s*-?\d{1,3}(?:\.\d+)?\s*,\s*-?\d{1,3}(?:\.\d+)?\s*,\s*-?\d{1,3}(?:\.\d+)?\s*\)",
    r"\b[A-Za-z]\s*[<>=]\s*\.?\d+(?:\.\d+)?",
    r"\b[A-Za-z]\s*\(\s*\d{1,4}\s*(?:,\s*\d{1,4})?\s*\)\s*=\s*-?\d",
    r"\bd\s*=\s*-?\d\.\d+",
    r"\bn\s*=\s*\d{1,5}\b",
    r"\b(?:mean|SD|std|median|range|age)\s*[:=]?\s*-?\d+(?:\.\d+)?",
    # Content addresses and surface identifiers.
    r"\bdocref://[0-9a-f]{64}\b",
    r"\bsha256[:-][0-9a-f]{6,64}\b",
    r"\b[0-9a-f]{32,64}\b",
    r"\b(?:lh|rh)[._-]?(?:white|pial|inflated|sphere|area|curv|thickness|orig"
    r"|face|cortex|ribbon|smoothwm)\b",
    # "face" is a FreeSurfer surface name as well as a body part, so the mesh
    # sense is allowed explicitly rather than left to collide with the (Q) rule.
    r"\bface\s+(?:surface|mesh|triangle|topology)\b",
    # Residues Safe Harbor expressly permits to remain.
    r"\b(?:age[ds]?\s+)?90\s*(?:\+|or\s+(?:older|above|more))\b",
    r"\bNPI\s*[:=]?\s*\d{10}\b",
    r"\b(?:fsaverage|fsaverage[\-_]\d|fs[\-_]lrh|fs[\-_]rh)\b",
    r"\b(?:MNI|Talairach|mni152|mni305|Talairach)\b",
    r"\b(?:vertex|vert|face|node|parcel|roi|voxel|coord(?:inate)?)[s]?\s*[=:]\s*\d+",
    # Machine timestamps and versions: dates, but nobody's birthday.
    r"\b\d{4}-\d{2}-\d{2}[T ]\d{2}:\d{2}(?::\d{2})?(?:\.\d+)?(?:Z|[+-]\d{2}:?\d{2})?\b",
    # The version allowance deliberately excludes one shape: an exact 3-2-4
    # dotted group. That is how "1.22.3456" and "2024.03.1122" are written, and it
    # is also exactly how a social security number looks when somebody types dots
    # instead of dashes, which the 2026-12-06 red-team pass did in order to watch
    # the guard accept it. A real version triple almost never carries a two-digit
    # middle and a four-digit tail together; an SSN always does. Everything else
    # about this allowance is unchanged, so "Python 3.13.2" and "12.34.56" still
    # pass -- both are in the must-pass list.
    r"\b(?!v?\d{3}\.\d{2}\.\d{4}\b)v?\d+\.\d+(?:\.\d+)?\b",
    r"\b(?:v|ver|version)\s*\d+\b",
    # Source file names, which carry long digit runs legitimately.
    r"\b[\w./-]+\.(?:nii(?:\.gz)?|gii|mgz|mgh|nrrd|dcm|gltf|glb|json|py|md|csv|tsv|tex|bib|txt|log|jsonl|sh|ps1|c|cpp|hpp|js|ts|tsx|yaml|yml|xml|html|css)\b",
]

_REFUSE_PATTERNS = [(rid, re.compile(p), desc) for rid, p, desc in _REFUSE]
_ADVISORY_PATTERNS = [(rid, re.compile(p), desc) for rid, p, desc in _ADVISORY]
_ALLOW_PATTERNS = [re.compile(p) for p in _ALLOW]

# Fields of a log or memory record that carry free text a human typed or a file
# dumped.
SCANNABLE_FIELDS = ("text", "question", "answer", "title", "note", "uri",
                    "summary", "tags", "derived_from", "refs", "supersedes")


def rule_ids(tier: str = "refuse"):
    """Every rule id, so configuration can name one to turn it off."""
    if tier == "advisory":
        return [rid for rid, _p, _d in _ADVISORY]
    if tier == "both":
        return rule_ids("refuse") + rule_ids("advisory")
    return [rid for rid, _p, _d in _REFUSE]


# ---------------------------------------------------------------------------
# The Safe Harbor map, from endnote 15 of the OCR summary (45 CFR
# 164.514(b)(2)). Categories A-R are the identifiers that must ALL be removed
# before health information stops being protected, because the summary states
# "there are no restrictions on the use or disclosure of de-identified health
# information." That sentence is why this map exists: it is the one place the
# regulation says exactly what to strip, and it is a permission as much as a
# prohibition. Get it right and ordinary research text is clearly free to
# travel, rather than being blocked on a guess.
# ---------------------------------------------------------------------------
SAFE_HARBOR_CATEGORIES = [
    ("A", "Names",
     ["named_subject", "condition_with_relationship",
      "condition_before_relationship"]),
    ("B", "All geographic subdivisions smaller than a State (street address, "
          "city, county, precinct, ZIP, equivalent geocodes), except the initial "
          "three ZIP digits where that block exceeds 20,000 people",
     ["street_address", "geocode_of_residence", "postal_code_full",
      "postal_code_stated"]),
    ("C", "All elements of dates except year for dates directly related to the "
          "individual (birth, admission, discharge, death), and all ages over 89",
     ["dob_or_dod", "birth_year_with_subject", "exact_event_date_with_subject",
      "exact_date_of_person", "age_over_89", "clinical_note_heading",
      "exact_month_day"]),
    ("D", "Telephone numbers", ["telephone"]),
    ("E", "Fax numbers", ["fax_number"]),
    ("F", "Electronic mail addresses",
     ["email_in_subject_context", "email_generic"]),
    ("G", "Social security numbers", ["ssn", "ssn_loose"]),
    ("H", "Medical record numbers",
     ["mrn_or_accession", "record_id_column", "dicom_identity_tag"]),
    ("I", "Health plan beneficiary numbers", ["health_plan_beneficiary_number"]),
    ("J", "Account numbers", ["account_number_named", "card_like",
                              "account_number_of_person"]),
    ("K", "Certificate or license numbers", ["license_or_certificate_number"]),
    ("L", "Vehicle identifiers and serial numbers, including license plates",
     ["vehicle_identifier", "vehicle_identifier_of_person"]),
    ("M", "Device identifiers and serial numbers",
     ["device_serial", "device_serial_of_person"]),
    ("N", "Web Universal Resource Locators (URLs)", ["url_of_person"]),
    ("O", "Internet Protocol (IP) address numbers",
     ["ip_address", "ip_address_identifies_person"]),
    ("P", "Biometric identifiers, including finger and voice prints",
     ["biometric_identifier"]),
    ("Q", "Full face photographic images and any comparable images",
     ["full_face_image_or_undefaced_mri"]),
    ("R", "Any other unique identifying number, characteristic, or code",
     ["per_subject_data_table", "generic_code_of_person", "genomic_variant",
      "genome_assembly_header", "quasi_identifier_combination"]),
]

# Not identifier categories: restrictions on a USE, from the body of the summary
# rather than from endnote 15.
USE_RESTRICTION_RULES = [
    ("psychotherapy_session_notes",
     "Psychotherapy notes need authorization even for treatment, payment and "
     "health care operations (45 CFR 164.508(a)(2)), so no permitted-use theory "
     "carries them here"),
    ("phi_for_marketing_or_sale",
     "Authorization is required for marketing, and for disclosure in exchange "
     "for direct or indirect remuneration (p12)"),
    ("radiology_narrative",
     "A Findings/Impression narrative is health information about one person "
     "whatever its identifiers, so it is refused as content rather than as a "
     "strippable field"),
]

_RULE_TO_CATEGORY = {}
for _letter, _label, _rules in SAFE_HARBOR_CATEGORIES:
    for _r in _rules:
        _RULE_TO_CATEGORY.setdefault(_r, _letter)


def safe_harbor_audit(text, rules_off=None) -> dict:
    """Which Safe Harbor categories are still present in this text.

    The question is not "is this blocked" but "what would I have to remove for
    this to be de-identified" -- the useful question before a write, and the one
    scan_text cannot answer because it stops at the first refusal.

    A True `deidentifiable_safe_harbor` means no listed identifier category was
    found. It does NOT mean the text is de-identified: the same clause that
    lists the identifiers also requires no actual knowledge that the residue
    could identify someone, and that is a judgement about the reader's other
    data, which no scanner holds.
    """
    findings = scan_text(text, rules_off=rules_off)
    present, blocked = {}, []
    for hit in findings:
        letter = _RULE_TO_CATEGORY.get(hit["rule"])
        if letter is None:
            continue
        entry = present.setdefault(letter, {"rules": [], "tiers": set()})
        entry["rules"].append(hit["rule"])
        entry["tiers"].add(hit["tier"])
        if hit["tier"] == "refuse" and letter not in blocked:
            blocked.append(letter)
    labels = {letter: label for letter, label, _r in SAFE_HARBOR_CATEGORIES}
    return {
        "standard": "HIPAA Safe Harbor, 45 CFR 164.514(b)(2), as summarised in "
                    "endnote 15 of the OCR Privacy Rule Summary",
        "categories_present": sorted(present),
        "categories_absent": sorted(set(labels) - set(present)),
        "blocking_categories": sorted(blocked),
        "detail": {letter: {"label": labels[letter],
                            "rules": sorted(set(present[letter]["rules"])),
                            "tier": ("refuse"
                                     if "refuse" in present[letter]["tiers"]
                                     else "advisory")}
                   for letter in sorted(present)},
        "deidentifiable_safe_harbor": not blocked,
        "use_restriction_findings": [
            {"rule": rule_id, "why": why}
            for rule_id, why in USE_RESTRICTION_RULES
            if any(h["rule"] == rule_id for h in findings)],
        "limited_data_set_note":
            "A limited data set (45 CFR 164.514(e), endnote 43) may keep dates "
            "and town/city/State/ZIP, but only for research, public health or "
            "health care operations, and only where the recipient signs a data "
            "use agreement. This corpus is a folder every machine tails, so a "
            "recipient cannot be bound to a DUA and no limited data set is "
            "shareable here -- only fully de-identified content is.",
        "caveat": "No listed identifier found is not the same as de-identified. "
                  "The rule also requires no actual knowledge that what remains "
                  "could identify someone, alone or combined with other data.",
    }


def _mask(value: str) -> str:
    """A shape, not the value. The guard must not copy PHI into its own output."""
    text = str(value or "")
    if len(text) <= 4:
        return "*" * len(text)
    return "%s%s%s" % (text[:2], "*" * min(len(text) - 4, 24), text[-2:])


def _allow_spans(text: str):
    spans = []
    for pattern in _ALLOW_PATTERNS:
        for match in pattern.finditer(text):
            spans.append((match.start(), match.end()))
    spans.sort()
    merged = []
    for start, end in spans:
        if merged and start <= merged[-1][1]:
            merged[-1][1] = max(merged[-1][1], end)
        else:
            merged.append([start, end])
    return merged


def _covered(spans, start, end) -> bool:
    for s, e in spans:
        if s <= start and end <= e:
            return True
    return False

def _subject_spans(body):
    return [(m.start(), m.end()) for m in _SUBJECT_LANGUAGE.finditer(body)]


def _near_subject(spans, start, end) -> bool:
    """True when a subject word falls within the proximity window."""
    lo, hi = start - _CONTEXT_WINDOW, end + _CONTEXT_WINDOW
    for s, e in spans:
        if e >= lo and s <= hi:
            return True
    return False


def _context_findings(body, allowed, off):
    """Refusals that exist only because of what surrounds the token."""
    found = []
    spans = _subject_spans(body)
    if not spans:
        return found
    for rule_id, pattern, desc in _CONTEXT_ESCALATIONS:
        if rule_id in off:
            continue
        for match in pattern.finditer(body):
            if _covered(allowed, match.start(), match.end()):
                continue
            if not _near_subject(spans, match.start(), match.end()):
                continue
            found.append({"rule": rule_id, "tier": "refuse", "detail": desc,
                          "offset": match.start(),
                          "length": match.end() - match.start(),
                          "evidence": _mask(match.group(0)),
                          "escalated": True})
    return found


def _quasi_findings(body, allowed, off):
    """The combination / actual-knowledge check over one blob of text."""
    classes = []
    first_at = None
    for name, pattern in _QUASI_IDENTIFIERS:
        if name in off:
            continue
        for match in pattern.finditer(body):
            if _covered(allowed, match.start(), match.end()):
                continue
            if name == "individual_age" and _is_aggregate_age(body, match.start()):
                continue
            if name not in classes:
                classes.append(name)
                if first_at is None or match.start() < first_at:
                    first_at = match.start()
            break
    if len(classes) < _QUASI_ADVISE_AT:
        return []
    tier = "refuse" if len(classes) >= _QUASI_REFUSE_AT else "advisory"
    detail = ("no listed identifier, but %d distinct quasi-identifiers together "
              "(%s). Safe Harbor also requires no actual knowledge that the "
              "residual information could identify someone, and a cohort this "
              "narrow can be a single person" % (len(classes), ", ".join(classes)))
    return [{"rule": "quasi_identifier_combination", "tier": tier,
             "detail": detail, "offset": first_at or 0, "length": 0,
             "evidence": "[%d quasi-identifier classes]" % len(classes),
             "quasi_classes": classes}]


# Characters that carry no visible content and no meaning in the text, and exist
# in practice only to break a digit run in half: zero-width space and the joiners,
# word joiner, BOM, soft hyphen, the bidi overrides and isolates, and the invisible
# math operators. Text pasted out of a PDF, a portal or a spreadsheet arrives with
# these in it constantly, and before v3 every one of them was a working bypass:
# "123<U+200B>-45-6789" is the same nine digits and matched nothing at all.
_FORMAT_CHOPS = frozenset(
    "\u200b\u200c\u200d\u2060\ufeff\u00ad\u180e"
    "\u202a\u202b\u202c\u202d\u202e"
    "\u2066\u2067\u2068\u2069"
    "\u2061\u2062\u2063\u2064"
)


def _fold_digit(ch):
    """Map a digit written in any script onto its ASCII spelling.

    Python's \\d is already Unicode-aware, so it does match an Arabic-Indic digit.
    The gap is everywhere this module spells the class out -- mrn_or_accession
    wants [A-Za-z0-9][A-Za-z0-9_-]{2,}, and an Arabic-Indic value is not in that
    class, so "MRN: ١٢٣٤٥٦٧" matched nothing while "MRN: 1234567" was refused.
    Superscript and subscript digits are worse: they are digits but not decimal
    ones, so \\d misses them too. NFKC folds the fullwidth and super/subscript
    forms; unicodedata.decimal folds the digit scripts NFKC leaves where they are.
    A character that is a digit but has no decimal value is left alone rather
    than guessed at.
    """
    if "0" <= ch <= "9":
        return ch
    if not ch.isdigit():
        return ch
    try:
        return str(unicodedata.decimal(ch))
    except ValueError:
        return ch


def _normalize_for_scan(text):
    """A copy of `text` with the obfuscation shapes folded away.

    Never stored, indexed or echoed -- only matched, and only when it differs from
    the original. Stripping characters that have no visual representation and
    folding digit scripts is not a rewrite of the text: the value it carries is the
    same value, which is precisely why matching the folded copy is the point.
    """
    body = str(text or "")
    if not body:
        return body
    body = unicodedata.normalize("NFKC", body)
    out = []
    for ch in body:
        if ch in _FORMAT_CHOPS:
            continue
        out.append(_fold_digit(ch))
    return "".join(out)


def _scan_body(body, off, tiers):
    """Every finding in one string, unsorted. `off` is a set of rule ids to skip."""
    allowed = _allow_spans(body)
    groups = []
    if "refuse" in tiers:
        groups.append(("refuse", _REFUSE_PATTERNS))
    if "advisory" in tiers:
        groups.append(("advisory", _ADVISORY_PATTERNS))
    found = []
    for tier, patterns in groups:
        for rule_id, pattern, desc in patterns:
            if rule_id in off:
                continue
            for match in pattern.finditer(body):
                if _covered(allowed, match.start(), match.end()):
                    continue
                found.append({"rule": rule_id, "tier": tier, "detail": desc,
                              "offset": match.start(),
                              "length": match.end() - match.start(),
                              "evidence": _mask(match.group(0))})
    # Contextual escalation and the combination check run after the flat rules,
    # because both decide a tier from context rather than from the token itself.
    if "refuse" in tiers:
        found.extend(_context_findings(body, allowed, off))
    for hit in _quasi_findings(body, allowed, off):
        if hit["tier"] in tiers:
            found.append(hit)
    return found


def scan_text(text, rules_off=None, tiers=("refuse", "advisory")) -> list:
    """Every finding in one string, as dicts. An empty list means nothing matched.

    A match swallowed by an allow pattern is dropped silently, on purpose: the
    allow list exists so that 'sub-01' and 'x=-24' stop being findings at all, and
    reporting them as suppressed findings would put back the noise the list is
    there to remove.

    `rules_off` names rule ids to skip. It is a configuration argument, not a
    per-call one -- callers pass it from security.phi_guard.rules_off, so turning
    a rule off is a recorded decision rather than a flag typed under pressure.

    Two passes, and the second only when it would differ from the first. The first
    matches the text exactly as written, so every offset it reports is an offset
    into the caller's own string. The second matches a normalised copy -- format
    characters stripped, digit scripts folded -- and contributes only the rules the
    first pass did not already find, each marked via="normalized" and
    offset_basis="normalized" so a reader knows that offset points into the folded
    copy rather than into their text. Text with nothing hidden in it normalises to
    itself and never pays for the second pass, which is what keeps this from
    altering one existing verdict.
    """
    body = str(text or "")
    if not body.strip():
        return []
    off = {str(r) for r in (rules_off or [])}
    found = _scan_body(body, off, tiers)
    norm = _normalize_for_scan(body)
    if norm != body and norm.strip():
        seen = {f["rule"] for f in found}
        for hit in _scan_body(norm, off, tiers):
            if hit["rule"] in seen:
                continue
            seen.add(hit["rule"])
            hit["via"] = "normalized"
            hit["offset_basis"] = "normalized"
            found.append(hit)
    found.sort(key=lambda f: (f["tier"] != "refuse", f["offset"]))
    return found


def scan_record(record: dict, rules_off=None, extra_text: str = "") -> dict:
    """Scan one log record or memory record.

    Every textual field is scanned, including the small ones. A vote's `note` and
    a tombstone's reason are free text a human typed, and they are exactly where a
    name ends up, so they are not exempt.
    """
    findings = []
    for field in SCANNABLE_FIELDS:
        value = record.get(field) if isinstance(record, dict) else None
        if value in (None, "", [], {}):
            continue
        blob = value if isinstance(value, str) else repr(value)
        for hit in scan_text(blob, rules_off=rules_off):
            hit["field"] = field
            findings.append(hit)
    if extra_text:
        for hit in scan_text(extra_text, rules_off=rules_off):
            hit.setdefault("field", "extra")
            findings.append(hit)
    refuse = [f for f in findings if f["tier"] == "refuse"]
    return {"refuse": bool(refuse),
            "verdict": ("refuse" if refuse
                        else ("advisory" if findings else "clean")),
            "guard_version": GUARD_VERSION,
            "findings": findings,
            "refused_by": sorted({f["rule"] for f in refuse}),
            "advisory_count": sum(1 for f in findings
                                  if f["tier"] == "advisory")}


def refusal_message(scan: dict, where: str = "this record") -> str:
    """The error a caller sees. Names rules and fields, never the value."""
    rules = scan.get("refused_by") or []
    fields = sorted({f.get("field", "?") for f in scan.get("findings", [])
                     if f.get("tier") == "refuse"})
    return " ".join([
        "PHI_GUARD_REFUSED: %s matches %d rule(s) that identify a human subject "
        "-- %s -- in field(s) %s." % (where, len(rules), ", ".join(rules),
                                      ", ".join(fields)),
        "The shared corpus is plaintext, copied to every contributor's index and "
        "searched back into model context, so this write was stopped rather than "
        "queued: a queued PHI record is still delivered on the next sync.",
        "What to do: remove the identifier and publish the knowledge instead. "
        "Methods, decisions, results and aggregate figures are what the corpus "
        "is for -- 'n=42, mean age 24.3, p=0.001, MNI (-24,-52,-8)' is fine; a "
        "record number, DICOM header, DOB or name is not.",
        "To see every category at once rather than one rule at a time, run "
        "rag_check_deidentification on the draft: it lists which of the 18 HIPAA "
        "Safe Harbor identifiers (45 CFR 164.514(b)(2)) are still present.",
        "There is no per-call override, deliberately. If a rule is wrong for a "
        "legitimate use, disable that rule id in security.phi_guard.rules_off so "
        "the decision is visible in configuration.",
        "A clean verdict is NOT a claim of safety: this matches identifier shapes "
        "and cannot read prose. Do not paste subject data in the first place.",
    ])

def selftest() -> dict:
    """Prove the guard both catches and spares, from inside the module.

    The must-pass half matters as much as the must-refuse half. A guard that
    flags legitimate neuroimaging content is not a safe guard, it is an obstacle
    that gets disabled, and the PHI then walks through the hole cut to make the
    noise stop.

    Fixture values are invalid or reserved by construction: SSNs in ranges the
    SSA never issues, example.com per RFC 2606, and 555-01xx numbers reserved for
    fictional use -- so the fixture list is not itself a leak.
    """
    must_refuse = [
        ("ssn", "participant ssn 123-45-6789 recorded at intake"),
        ("mrn_or_accession", "scan pulled for MRN: 8847192 from the archive"),
        ("dicom_identity_tag", "PatientID=9917234 PatientName=Doe^Jane"),
        ("dob_or_dod", "subject DOB 1948-03-11 scanned the same day"),
        ("telephone", "call the participant on 212-555-0142 to reschedule"),
        ("street_address", "participant lives at 4414 Biscayne St Miami"),
        ("age_over_89", "recruited a 94 year old with mild atrophy"),
        ("named_subject", "the patient named Mary Whitfield refused consent"),
        ("per_subject_data_table", "| subject_id | hippocampal_vol |\n|--|--|"),
        ("genomic_variant", "carrier of NM_000021.2:c.1234A>G in APP"),
        ("clinical_note_heading", "Chief Complaint: memory lapses since March"),
        ("radiology_narrative",
         "Findings: the study shows mild" + " x" * 20 +
         " prominence. Impression: no acute hemorrhage or mass effect."),
        ("email_in_subject_context", "guardian contact jdoe@example.com"),
        ("condition_with_relationship",
         "the mother was diagnosed with Alzheimer disease in 2019"),
        ("condition_before_relationship",
         "Alzheimer disease was later diagnosed in her father"),
        ("birth_year_with_subject", "the participant was born in 1951"),
        ("icd_style_code", "dx: F20.0 first admission"),
        # --- Safe Harbor categories added from the OCR summary, endnote 15.
        ("fax_number", "fax the report to 212-555-0177 at the clinic"),
        ("health_plan_beneficiary_number",
         "member id H441209879 covered the scan"),
        ("account_number_named",
         "billing account number 8834019927 settled the session"),
        ("license_or_certificate_number",
         "driver license no D4419021 was on file at check-in"),
        ("biometric_identifier",
         "voice print template: a8f3c9211b stored at enrollment"),
        ("full_face_image_or_undefaced_mri",
         "the T1w was left non-defaced so we could check skull stripping"),
        ("psychotherapy_session_notes",
         "I pasted the psychotherapy notes from session four"),
        ("phi_for_marketing_or_sale",
         "the patient list will be sold to a vendor for their campaign"),
        ("geocode_of_residence",
         "home geocode 25.7891 -80.2012 put them two blocks away"),
        ("postal_code_full", "participant zip: 33139 for the follow-up letter"),
        ("exact_event_date_with_subject",
         "the patient was scanned on 03/11/2019 and discharged after"),
        # Digits between the subject word and the date defeat a sequence
        # pattern; this is the case that exposed it and it is why the date rule
        # is a proximity check rather than an ordered one.
        ("exact_date_of_person",
         "Participant 12 was scanned on 03/11/2019 and the report followed"),
        ("exact_date_of_person",
         "admission recorded as 2019-03-11 for the enrolled volunteer cohort"),
        ("ip_address_identifies_person",
         "the workstation the patient used had ip 10.4.22.7"),
        ("device_serial_of_person",
         "the patient carries a pacemaker serial PM8827419"),
        ("url_of_person",
         "the participant's portal record sits at "
         "https://portal.example.org/p/99217"),
        ("generic_code_of_person",
         "re-identification key: 7f3a9c2b81d4 maps subject 12"),
        # --- v3: the same identifiers with the separators swapped, hidden, or
        # written in another script. Each of these was a measured miss in the
        # 2026-12-06 red-team pass -- the dashed ASCII form was refused and this
        # form was accepted, in the same run, over the same value. The invisible
        # characters are written as escapes rather than pasted, so that this
        # fixture list does not itself contain a character a reviewer cannot see.
        ("ssn_spaced", "participant id 123 45 6789 recorded at intake"),
        ("ssn_spaced", "123.45.6789 was written on the paper form"),
        ("ssn_spaced", "123\\45\\6789 copied out of the legacy export"),
        ("ssn", "participant ssn 123\u200b-45\u200b-6789 pasted from the portal"),
        ("ssn", "ssn 123\uff0d45\uff0d6789 typed with fullwidth hyphens"),
        ("mrn_or_accession",
         "MRN: \u0661\u0662\u0663\u0664\u0665\u0666\u0667 scanned the same day"),
        ("telephone_spaced",
         "call the participant on 212 555 0142 to reschedule"),
        ("dob_bare_full_date",
         "the participant was born 1948-03-11 at city hospital"),
        ("dob_written_out_with_subject",
         "the patient enrolled on March 11, 1948 per the paper chart"),
        # The actual-knowledge prong: no identifier at all, still identifying.
        ("quasi_identifier_combination",
         "a retired teacher, 87, from a rural county of 9,000, scanned March 12"),
    ]
    must_pass = [
        # Cohort language is methods, not a disclosure about a person. These
        # must pass or the guard would refuse most clinical-methods notes.
        "patients with dementia were excluded (n=4)",
        "participants with a dementia diagnosis did not return for run-2",
        "the Alzheimer group showed greater atrophy; n=12, p=0.002",
        "Huntington carriers were compared with controls (d=0.81)",
        "MNI peak at x=-24, y=-52, z=-8 with p=0.001, t(34)=2.13",
        "n=42, mean age 24.3, SD 3.1; d=0.55; F(2,60)=3.9",
        "indexed sub-017/ses-followup/anat/sub-017_ses-followup_T1w.nii.gz",
        "pointer docref://" + "a" * 64 + " resolves on peer sync",
        "regressed on vertex 118234 of fsaverage lh.white, parcel 12",
        "swept at dt=0.016666 for 10s; spectral radius 1.0004 at k=100",
        "gate 19 passed: registry holds 131 tools across 18 servers",
        "sha256:9f2b1c4d7e8a matched the staged bytes exactly",
        "the 2025-11-25 cleanup deleted 12 load-bearing files; see _verify_all",
        "Explicit Euler on an oscillator has no stable dt: det = 1+k*dt^2 > 1",
        "rag_search_hybrid returned 8 hits, candidates 8752",
        "coords (-24, -52, -8) and (12, 6, -30) both survived round-trip",
        "task-rest, run-2, acq-HCP, ses-baseline in the BIDS tree",
        "threshold |r| >= 0.3 gave mean degree 41.7 and density 0.08",
        "Python 3.13.2, torch 2.5.1, numpy 2.1.0 on Windows 11",
        # --- Residues Safe Harbor expressly permits to remain, and tokens that
        # only become identifiers near subject language. Each of these is a
        # refusal waiting to be wrongly triggered by a rule written too broadly.
        "age 90 or older was the only age band reported, per Safe Harbor",
        "recruited from ZIP 021 across three sites, no finer geography kept",
        "the lh.face surface was resampled onto fsaverage and smoothed",
        "NPI 1234567893 belongs to the referring radiologist, not the subject",
        "cohort mean age 71.4, SD 6.2, n=88, 44 female, 44 male",
        "swept at dt=1.5 for 10s with a 2.4 ms budget and 1.8 margin",
        "the phantom serial 552191234 was logged twice during calibration",
        "workstation 10.4.22.7 dropped the mount twice before the rerun",
        "patients were recruited across 2019-2021 with no per-person dates kept",
        "the defaced release copies passed the face-check script unchanged",
        "a single site ran task-rest; n=12 excluded one scanner artifact",
        # The date escalation is driven by the clinical-only word set. These use
        # the ambiguous loose-set words alongside a full date, and must pass or
        # ordinary engineering logs become unwriteable.
        "in this case the 2025-07-14 run reused the cached index unchanged",
        "clients were migrated on 2024-03-02 and the sync hash verified clean",
        "the resident daemon restarted at 2026-01-09 after the mount dropped",
        # --- The exact strings a corpus sweep flagged as false positives. Each
        # is real text from this project's own documentation, which is indexed
        # into the corpus. If any of these is refused, the guard is refusing the
        # workspace's own engineering notes, and the honest response is to fix
        # the rule rather than to add it to rules_off.
        "rag_health_check reports the vector fingerprint and the shared root",
        "do not spoof a browser fingerprint to reach the publisher URL",
        "a fingerprint mismatch is a hard error, not something to search through",
        "plan_id_manifest was regenerated before the sweep ran",
        "the MCP client fetched http://127.0.0.1:8000/mcp and mounted Z: again",
        "the client retried 10.4.22.7 three times; the case was a stale handle",
        "policy_id for the access policy rotated on 2025-06-30",
        # The escalation that used to refuse a bare "fingerprint" beside clinical
        # language was removed after it refused, in production, a note explaining
        # this very rule: the sentence below names the word while saying it is a
        # hash, and sits close enough to "subject" to have been escalated. A rule
        # that cannot survive being written about is not a usable rule.
        "a fingerprint is a hash, not subject data, when the corpus indexes it",
        # --- v3 precision. Exactly the shapes the new separator and date rules
        # could wrongly catch, written as the ordinary engineering and methods
        # text they are. A thousands-separated number is 3-3-3, not 3-3-4; a
        # version triple is 2.2.2, not 3-2-4; a release date has no clinical role
        # word in front of it; and "born" without a date after it is prose.
        "the release shipped on March 11, 2019 and the migration followed",
        "he said the ticket was closed on March 11, 2019, with no role word near it",
        "values 1 234 567 and 89 000 were both within tolerance",
        "the legacy export used 12.34.56 as a version triple, not an id",
        "this typeface was born again as a monospace cut in 1951 and renders fine",
    ]

    bad_refuse, bad_pass = [], []
    for rule, sample in must_refuse:
        scan = scan_record({"text": sample})
        if not scan["refuse"] or rule not in scan["refused_by"]:
            bad_refuse.append({"expected_rule": rule, "got": scan["refused_by"],
                               "sample": sample[:60]})
    for sample in must_pass:
        scan = scan_record({"text": sample})
        if scan["refuse"]:
            bad_pass.append({"unexpected_rules": scan["refused_by"],
                             "sample": sample[:70]})
    # A clean verdict must not be able to carry the value it matched.
    probe = scan_record({"text": "SSN 123-45-6789 on file"})
    leak = [f for f in probe["findings"]
            if "123-45-6789" in f["evidence"] or "45-67" in f["evidence"]]
    off_ok = scan_record({"text": "SSN 123-45-6789"},
                         rules_off=["ssn"])["verdict"] != "refuse"
    # Rule descriptions are copied into every finding, so an identifier-shaped
    # literal inside one of them reaches tool output and model context on every
    # single refusal. That makes an automated "did the output leak PHI" scan
    # worthless, because the guard's own example text trips it -- which is how
    # this was caught. A description names a shape; it must never hold an
    # instance of the shape it names.
    literal = re.compile(r"\b\d{3}-\d{2}-\d{4}\b"
                         r"|\b\d{1,2}[/.]\d{1,2}[/.]\d{2,4}\b"
                         r"|\b\d{3}[.-]\d{3}[.-]\d{4}\b"
                         r"|\b\d{7,}\b")
    desc_offenders = [rid for rid, _p, desc in list(_REFUSE) + list(_ADVISORY)
                      if literal.search(desc)]
    desc_offenders += [e[0] for e in _CONTEXT_ESCALATIONS
                       if literal.search(e[2])]
    return {"guard_version": GUARD_VERSION,
            "must_refuse_total": len(must_refuse),
            "must_refuse_failed": bad_refuse,
            "must_pass_total": len(must_pass),
            "must_pass_failed": bad_pass,
            "evidence_leaks": len(leak),
            "descriptions_with_identifier_literals": desc_offenders,
            "rules_off_honoured": off_ok,
            "pass": (not bad_refuse and not bad_pass and not leak and off_ok
                     and not desc_offenders)}


if __name__ == "__main__":
    import json
    import sys
    result = selftest()
    print(json.dumps(result, indent=2))
    sys.exit(0 if result["pass"] else 1)

