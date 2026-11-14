"""Record the completed result/domain review; acceptance still needs the Lean query gate."""
from datetime import UTC, datetime
from hashlib import sha256
import ast
import json
from pathlib import Path

ROOT = Path(__file__).resolve().parents[3]
WORK = ROOT / 'outputs/research/mathematics'
draft = json.loads((WORK/'paper-scope-p1-p15-result-draft.json').read_text(encoding='utf8'))

# These are reviewed mathematical scopes, not claims to have formalized entire papers.
REVIEW = {
 'P1': ('EUROCRYPT 2002, sections 3.1-3.3',
   ['https://link.springer.com/content/pdf/10.1007/3-540-46035-7_35.pdf'],
   'The two collectors enumerate all 256 bytes, confirm last-byte padding by changing byte 14, require a singleton and XOR the preceding block. The formal confirmed filter and 4352-query bound cover that schedule.',
   'Known IV and stable exact PKCS#7 oracle. Deterministic mathematical recovery; no accidental-padding probability premise.',
   'Challenge 17 ambiguity correction; the conservative full-scan bound differs from the paper average, without being a paper erratum.'),
 'P2': ('1949 article: Vernam example and redundancy/perfect-secrecy distinction; XOR reuse is rederived directly',
   ['https://pages.cs.wisc.edu/~rist/642-spring-2014/shannon-secrecy.pdf'],
   'Both column scorers use the same byte/capitalization scores and enumerate keys in ascending order. Strict improvement preserves the first maximum. Transposition/truncation and crib cancellation have separate endpoints.',
   'Cancellation is unconditional algebra. Language recovery requires the displayed unique-best specification; no universal identifiability or arbitrary-language failure law is asserted.',
   'No new paper erratum. Keep corpus evidence separate from a distribution-free guarantee.'),
 'P3': ('1998 recurrence/tempering; author scalar initialization revision 2002-01-26',
   ['https://www.math.sci.hiroshima-u.ac.jp/m-mat/MT/MT2002/emt19937ar.html',
    'https://www.math.sci.hiroshima-u.ac.jp/m-mat/MT/MT2002/CODES/mt19937ar.c'],
   'Python masks scalar initialization to 32 bits; C# uses unchecked uint arithmetic. Both use 624/397, the published masks and tempering, advancing the in-place twist one word at a time. Manual cloning inverts exactly 624 actual observations; scans retain all matching seeds.',
   'The recurrence and clone prediction are deterministic for all modeled windows. Bounded seed inclusion is not unique seed identification. Array initialization, real outputs, primitivity and equidistribution are outside this scoped claim.',
   'The 2002 initializer is an author-published improvement, not a newly discovered paper error. The original PDF timed out; the actual implemented scalar revision and constants were checked against author source.'),
 'P4': ('Merkle meta-method; Damgard section 3 serial construction; actual SHA-1/MD4 strengthening conventions',
   ['https://link.springer.com/content/pdf/10.1007/0-387-34805-0_40.pdf',
    'https://link.springer.com/content/pdf/10.1007/0-387-34805-0_39.pdf'],
   'Manual extension uses explicit glue bytes, the guessed processed count and the appropriate public-state decoder/resume routine. SHA-1 length words are big endian; MD4 words and length are little endian. The generic continuation theorem also supplies later equal-prefix/suffix compositions.',
   'Finite candidate-list inclusion of the true key length gives an accepted extension. A successful extension need not uniquely identify the key length. Fixed-width native lengths require representability; no hash collision-resistance reduction is credited.',
   'Challenge 28 tamper-check limitation is documented. No new Merkle/Damgard paper erratum.'),
 'P5': ('Kocher sections 1-3 as timing-channel context; challenge early-exit comparator/median model is the implemented object',
   ['https://paulkocher.com/doc/TimingAttacks.pdf'],
   'Comparator prefix work, complete candidate scans, manual sorting/median and adaptive prefix transport are mapped separately from the probability proof. The finite wide-word sampler and candidate unions include sampler rejection and every bad decision.',
   'Under the displayed measurable IID uniform 192-bit source-word law and model-to-failure inclusion, score error is below 2^-129 and sampler rejection below 2^-129, hence wrong-or-none is below 2^-128. Fixed-seed SHA-256 fixture output is not proved IID; arbitrary HTTP noise is not covered.',
   'No Kocher erratum is asserted from OCR or by using a different comparator model. The paper supplies no universal remote-noise tail bound.'),
 'P6': ('1976 section III public key distribution, followed by challenge-specific malicious value/generator cases',
   ['https://ee.stanford.edu/~hellman/publications/24.pdf'],
   'Both arithmetic routes use explicit square-and-multiply and the same reduction identities. Shared exponents, zero/modulus public values and generators 1, p and p-1 map to separate algebraic cases and validation checks.',
   'Agreement is deterministic modular algebra. Zero-base conclusions require positive exponents; minus-one conclusions retain parity. No discrete-log hardness theorem follows.',
   'No new paper erratum; degenerate parameter validation is explicit.'),
 'P7': ('CRYPTO 1997 sections 2.1-2.2 and subgroup-membership countermeasure in the conclusion',
   ['https://link.springer.com/content/pdf/10.1007/BFb0052240.pdf'],
   'Exact-order construction, complete finite residue scan, Euclidean inverse and compatible generalized CRT are checked mathematical programs. The protected native challenge-57 files are excluded from inspection/import/execution and remain a named handoff.',
   'Deterministic completion requires the stated order, secret range and tag separation. The 268057-comparison ideal-256-bit-tag union budget is conditional on that tag law; actual HMAC pseudorandomness is not proved.',
   'No new paper erratum. Missing public subgroup validation is modeled; tag responses are not treated as injective by definition.'),
 'P8': ('NDSS 1998 sections 3.2.1-3.2.4, especially the simplified-B dictionary issue',
   ['https://www.ndss-symposium.org/wp-content/uploads/2017/09/The-Secure-Remote-Password-Protocol.pdf'],
   'Both challenge routes use the explicit integer/field encodings and manual SHA-256/HMAC route. Honest shared-secret equality transports to the exact proof bytes. The simplified dictionary server computes a proof for every distinct supplied word and retains all matches.',
   'Correct password inclusion is a premise for finite dictionary completeness. Transcript collisions remain possible. The challenge multiplier/scrambling/encoding conventions are explicit, rather than advertised as the 1998 protocol or SRP-6a verbatim.',
   'No new Wu erratum; zero-key acceptance is the deliberately weakened challenge validation case.'),
 'P9': ('1978 section V algorithm and section VI correctness; multiplicativity is separately derived',
   ['https://people.csail.mit.edu/rivest/Rsapaper.pdf'],
   'The handwritten modular power, extended Euclidean inverse and fixed-width byte routes correspond to the checked arithmetic. The two-prime proof covers every residue, including values divisible by either prime. Product powers and inverse unblinding supply later challenge algebra.',
   'Distinct primes, canonical representatives and exponent coprimality remain mathematical preconditions. Key-generation primality/rejection probabilities require their separate whole-challenge allocation.',
   'No new RSA paper erratum; a prime-product modulus is not assumed prime.'),
 'P10': ('CRYPTO 1985 introduction, exponent-three same-message/three-recipient special case',
   ['https://link.springer.com/content/pdf/10.1007/3-540-39799-X_29.pdf'],
   'Both manual CRT routes reduce the assembled sum modulo the modulus product before the actual integer-Newton root. General Newton floor bounds and termination compose with the bounded cube/CRT theorem.',
   'Pairwise coprimality and the message bound give deterministic exact recovery. Related-message polynomials, Coppersmith and an optimal Newton iteration rate are not claimed.',
   'Challenge 40 unreduced-CRT instruction is disproved by the retained counterexample.'),
 'P11': ('Hal Finney firsthand report, 28 August 2006; trailing-garbage/DigestInfo cube geometry',
   ['https://mailarchive.ietf.org/arch/msg/openpgp/5rnE9ZRN1AokBVj3VqblGlP63QE/'],
   'Manual encoding fixes block width, DigestInfo and actual message digest. The computed Newton ceiling is linked to its certified integer candidate and general cube window, then lax prefix acceptance and strict full-block rejection.',
   'The general interval theorem and concrete published message have distinct domains. Claims concern the displayed verifier predicates, not every ASN.1 parser.',
   'This is a firsthand rump-session report, not a peer-reviewed standalone paper; no new erratum is asserted.'),
 'P12': ('PKC 2003 section 3.3, replacing g by 0 or 1; g=p+1 is the challenge representative of 1 modulo p',
   ['https://link.springer.com/content/pdf/10.1007/3-540-36288-6_23.pdf'],
   'The zero-generator verifier requires a positive first exponent; concrete Hello/Goodbye hashes and inverses are certified. The magic r/s construction carries both inverse congruences and range conditions. Invalid generators are explicitly rejected.',
   'The displayed g=0 universal-acceptance wording omits the 0^0 exception, and strict DSA validation rejects r=0 anyway. Magic signatures retain unit/nonzero conditions. Other known-discrete-log replacements and unrelated curve-certification analysis are outside the two challenge cases.',
   'The already-proved challenge 45 zero-exponent correction also qualifies the unqualified g=0 sentence in paper section 3.3; it is not inferred from OCR.'),
 'P13': ('CRYPTO 1998 section 3.1 Steps 1, 2a/2b/2c, 3 and 4; section 3.2 heuristic performance qualification',
   ['https://yurichev.org/Bleich1/bleichenbacher98.pdf'],
   'Both routes explicitly blind with a unit, scan the first/multiple/single interval phases, use inclusive quotient and interval endpoints, preserve disjoint unions and unblind the singleton. Generic source traces check rejected bands, first-success stopping, empty 2c windows, quotient increments and exact query totals. Concrete 47/48 traces include actual RSA and initial/final blinding.',
   'General finite-execution soundness retains its execution premise. The 81474/124074-query completions are fixture-specific, under the prefix-only 00 02 oracle; there is no general 2000000-query completion theorem. The paper explicitly labels its query analysis heuristic. Any broader parent reliability claim must name and budget its search law, not infer it from those estimates.',
   'No paper erratum is asserted for using a weaker prefix oracle. Blinding requires an invertible multiplier, as already documented for challenge 41.'),
 'P14': ('JCSS 2000 section 1.1 chaining definition and fixed-length domain; challenge-specific variable-IV/length consequences',
   ['https://cseweb.ucsd.edu/~mihir/papers/cbc.pdf'],
   'Actual-AES fold/append and CBC invertibility yield IV compensation, fixed-IV splice and chosen-state bridge. Concrete JavaScript source bytes, bridge and tags are separately certified. Manual parser/browser interpretation is retained in its native handoff.',
   'Message/IV/alignment premises are explicit. The variable-length demonstrations do not refute the fixed-length PRF theorem, which is outside the required proof subset. Parser/browser acceptance is not an algebraic consequence.',
   'No new Bellare/Kilian/Rogaway erratum; preserve fixed-length and fixed-IV qualifications.'),
 'P15': ('FSE 2002 sections 1-3 for leakage/model and section 6.1 adaptive chosen input; CRIME deployment is context',
   ['https://link.springer.com/content/pdf/10.1007/3-540-45661-9_21.pdf'],
   'The complete manual codec proof covers cache order, maximal/oldest matching, overlapping decode and serialization. Full score and ordered-first-eight semantics include tie loss and rejection. All source-derived structural checks discharge the concrete certificate, every prefix and both-channel recovery.',
   'Lossless compression is proved for all finite byte lists. Concrete recovery is deterministic only on its explicit 44-byte teaching domain. Generic certificate soundness retains its checker premise. zlib is a distinct reference model, and C# reference tie sorting remains delegated; unique-minimum permutation safety covers the certified trace.',
   'Replace the broken IACR PDF URL with the verified publisher copy. No universal compression-bias theorem or paper erratum is invented.'),
}

FILES = {
 'P1': ['Python/Set3/Solution3_17.py','CSharp/Set3/Solution3_17.cs'],
 'P2': ['Python/Set3/Solution3_19.py','Python/Set3/Solution3_20.py','CSharp/Set3/Solution3_19.cs','CSharp/Set3/Solution3_20.cs'],
 'P3': [f'{language}/Set3/Solution3_{i}.{extension}' for i in range(21,25) for language,extension in [('Python','py'),('CSharp','cs')]],
 'P4': ['Python/Set4/extension.py','Python/Set4/hashes.py','CSharp/Set4/Extension.cs','CSharp/Set4/Hashes.cs'],
 'P5': ['Python/Set4/timing.py','CSharp/Set4/Timing.cs'],
 'P6': [f'{language}/Set5/Solution5_{i}.{extension}' for i in range(33,36) for language,extension in [('Python','py'),('CSharp','cs')]],
 'P7': [],
 'P8': [f'{language}/Set5/Solution5_{i}.{extension}' for i in range(36,39) for language,extension in [('Python','py'),('CSharp','cs')]],
 'P9': ['Python/Set5/Solution5_39.py','CSharp/Set5/Solution5_39.cs','Python/Set5/arithmetic.py','CSharp/Set5/Arithmetic.cs'],
 'P10': ['Python/Set5/Solution5_40.py','CSharp/Set5/Solution5_40.cs','Python/Set5/arithmetic.py','CSharp/Set5/Arithmetic.cs'],
 'P11': ['Python/Set6/Solution6_42.py','CSharp/Set6/Solution6_42.cs'],
 'P12': ['Python/Set6/Solution6_45.py','CSharp/Set6/Solution6_45.cs','Python/Set6/dsa.py','CSharp/Set6/Dsa.cs'],
 'P13': ['Python/Set6/bleichenbacher.py','CSharp/Set6/Bleichenbacher.cs','Python/Set6/Solution6_47.py','Python/Set6/Solution6_48.py','CSharp/Set6/Solution6_47.cs','CSharp/Set6/Solution6_48.cs'],
 'P14': ['Python/Set7/Solution7_49.py','Python/Set7/Solution7_50.py','Python/Set7/cbc_mac.py','CSharp/Set7/Solution7_49.cs','CSharp/Set7/Solution7_50.cs'],
 'P15': ['Python/Set7/Solution7_51.py','Python/Set7/lzss_manual.py','CSharp/Set7/Solution7_51.cs','CSharp/Set7/LzssManual.cs'],
}
expected = ['P'+str(i) for i in range(1,16)]
assert list(REVIEW) == list(FILES) == draft['paperIds'] == expected
reserved = json.loads((ROOT/'docs/benchmarks/compression-beam-source-checkpoint.json').read_text(encoding='utf8'))['reservedSourceSha256']
rows, native_pins = [], {}
for row in draft['rows']:
    paper = row['paperId']
    section,urls,correspondence,law,errata = REVIEW[paper]
    routes = []
    for path in FILES[paper]:
        assert path not in reserved
        data = (ROOT/path).read_bytes()
        text = data.decode('utf8')
        native_pins[path] = sha256(data).hexdigest()
        if path.endswith('.py'):
            # Parse source without importing or executing the module.
            tree = ast.parse(text)
            symbols = [{'symbol':node.name,'line':node.lineno} for node in ast.walk(tree)
                       if isinstance(node,(ast.ClassDef,ast.FunctionDef))]
        else:
            symbols = [{'line':i,'declaration':line.strip()} for i,line in enumerate(text.splitlines(),1)
                       if (' public ' in ' '+line or ' private ' in ' '+line) and '(' in line]
        assert symbols,path
        routes.append(dict(path=path,sha256=native_pins[path],sourceOnly=True,symbols=symbols))
    grouped = {}
    for endpoint in row['candidateEndpoints']:
        grouped.setdefault(endpoint['source'],[]).append(endpoint['name'])
    rows.append(dict(paperId=paper,reviewedSections=section,verifiedPrimarySources=urls,
        resultBundles=[dict(id=paper+'.'+str(i),mathematicalSource=path,theoremNames=names)
                       for i,(path,names) in enumerate(grouped.items(),1)],
        manualRouteReview=correspondence,manualRoutes=routes,
        probabilityAndDomainReview=law,errataDisposition=errata,
        protectedNativeInterpretationDelegated=paper=='P7',nativeCodeExecuted=False,
        mathematicalScopeReviewCompleted=True,completeChallenge=False))
target = WORK/'paper-scope-p1-p15-review.json'
target.write_text(json.dumps(dict(recordedAtUtc=datetime.now(UTC).isoformat(),rows=rows,
    nativeSourceSha256=native_pins,protectedSourcesExcluded=True,
    auditGateStillRequired=True,completeR104a=False,completeGoal=False),indent=2)+'\n',encoding='utf8')
print(json.dumps(dict(reviewedPapers=15,resultBundles=sum(len(r['resultBundles']) for r in rows),
    nativeSourceFiles=len(native_pins),nativeCodeExecuted=False,auditGateStillRequired=True)))
