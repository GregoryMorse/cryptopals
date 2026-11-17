"""Accept the 49–51 mathematical rows; never load native challenge code."""
from datetime import UTC, datetime
from hashlib import sha256
import json
from pathlib import Path
import sys

from check_mac_compression_entry import check

ROOT = Path(__file__).resolve().parents[1]
PROOF = 'docs/benchmarks/challenge-set7-mac-compression-entry-math-proofs.json'
TARGET = 'docs/benchmarks/challenge-finish-f08.json'


def digest(path): return sha256((ROOT / path).read_bytes()).hexdigest()
def read(path): return json.loads((ROOT / path).read_text(encoding='utf8'))


def rows(mode):
    assert mode in ['finish', 'verify']
    check('verify')
    proof = read(PROOF)
    definitions = [
        (49, 'CBCMACMessageEntry', 'no_bad_message49', ['P14'],
         'Both complete CBC-MAC constructions preserve the tag with correct byte/padding boundaries; the manual AES fold has exact finite work.',
         ['Arbitrary handwritten AES key and 16-byte blocks; the suffix blocks are exactly the PKCS#7-padded raw tail.',
          'Variable-IV replacement compensates the first block; original and replacement must differ when distinctness is claimed.',
          'Fixed-IV construction uses the correct observed full victim tag and includes all victim blocks, including its original padding, as new message data.',
          'Message parsing, account authorization, native protocol behavior, and outside-domain failures are separate.'],
         ['variable_iv_message', 'replacement_changes_message', 'fixed_iv_message', 'counted_mac_exact', 'no_bad_message49']),
        (50, 'CBCMACMessageEntry', 'no_bad_chosen_prefix', ['P14'],
         'Complete byte-framed chosen-prefix CBC-MAC collision, computed from the known key, plus the exact published original/forged AES tags.',
         ['Arbitrary handwritten AES key, aligned chosen prefix and original first block; the suffix block view represents the padded raw tail.',
          'The prefix tag is computed from the public known key. The bridge and message are constructed rather than assumed successful.',
          'The official byte fixture is separately kernel checked; JavaScript interpretation and runtime behavior remain outside the mathematical result.'],
         ['chosen_prefix_message', 'no_bad_chosen_prefix', 'counted_mac_exact']),
        (51, 'CompressionReadoutEntry', 'no_bad_readout', ['P15'],
         'Complete manual finite beam readout with all candidate/probe counts under a displayed score-separation domain, plus both exact retained instance length channels.',
         ['Positive cap, duplicate-free finite alphabet containing the nonempty target, and the displayed UniqueNext signal inequality for the actual manual length-profile score.',
          'The client sees score observations, public alphabet/cap/length, and starts with the empty prefix; the target is only a correctness variable.',
          'A weaker tied domain is accepted only through a fully checked minimum/rank trace and terminal singleton, never a supplied unchecked successful transcript.',
          'Manual/reference score routes agree; actual stream/CBC lengths use the handwritten compressor. The retained 44-byte instance discharges signal conditions through exact source proofs.',
          'Each candidate alignment profile is cached for its visit. Costs count probes and collector visits, not machine instructions; no universal compression-signal law is claimed.'],
         ['counted_run_exact', 'complete_manual_readout', 'tie_rank_sound', 'complete_tied_readout', 'no_bad_readout', 'length_channel_readout', 'official_instance_complete']),
    ]
    mathematics, probabilities = [], []
    for challenge, namespace, empty, papers, claim, domain, local_names in definitions:
        names = ['Cryptopals.' + namespace + '.' + name for name in local_names]
        if challenge == 50:
            names += ['Cryptopals.CBCMACJavaScript.' + name for name in ['original_source_bytes', 'visible_prefix_bytes', 'official_tag', 'chosen_prefix_tag', 'bridge_bytes', 'forged_tag']]
        assert set(names) <= set(proof['theoremNames'])
        empty = 'Cryptopals.' + namespace + '.' + empty
        event = 'negation of the complete framing/tag construction' if challenge != 51 else 'recover(score,cap,alphabet,target.length) differs from some target'
        mathematics.append(dict(challenge=challenge, mathematicalDispositionAccepted=True,
            status='general-manual-mathematics-proved-on-displayed-domain', claim=claim, domain=domain,
            researchPaperIds=papers, exactTheoremNames=names, proofReceipt=PROOF, proofReceiptSha256=digest(PROOF),
            wholeBadEvent=event, emptyWholeBadEventTheorem=empty,
            manualRoutes={'Lean': 'lean/' + namespace + '.lean'},
            nativeEvidence='No native source read or executed in this checkpoint; native correspondence and reference execution remain release obligations.',
            nativeReferenceReleaseCheckOpen=True, literalAstOrCompilerVerificationClaimed=False,
            outsideDomainProbabilityClaimed=False, completeWholeChallengeGoal=False))
        probabilities.append(dict(challenge=challenge, status='empty-whole-event-proved-on-displayed-domain',
            algorithmRandomized=False, environmentMayBeRandom=True, wholeBadEvent=event, emptyEventTheorem=empty,
            applicableEvents=dict(wrong='empty by the full construction/readout theorem on the displayed domain',
                no_answer='empty: deterministic constructed messages or complete finite beam readout',
                true_candidate_rejection='empty on the displayed signal/framing domain; ties require the explicit checked rank conditions',
                calibration_rejection='not applicable: no calibration stage',
                exhaustion='empty under the proved full finite AES-block or candidate/probe work caps',
                fallback_failure='not applicable: no randomized fallback'), domain=domain,
            samplingLaw='any probability law supported on the displayed deterministic domain',
            wholeFailureBound=dict(numerator=0, denominator=1), engineeringTarget=dict(numerator=1, denominator=2**128),
            boundCoversWrongAndAbsentOutputs=True, proofReceipt=PROOF, proofReceiptSha256=digest(PROOF),
            nativeRuntimeOrPhysicalFailureProbabilityClaimed=False))
    receipt = dict(recordedAtUtc=datetime.now(UTC).isoformat(), passed=True, pureMathematicsOnly=True,
        requiredChallengeIds=list(range(1, 67)), acceptedChallengeIds=[49, 50, 51],
        mathematicalRows=mathematics, probabilityRows=probabilities,
        completeF08MathematicalDispositions=True, deferredChallengeIds=[47, 48],
        nextChallenge=52, completeR104e2=False, completeMathematics=False, completeGoal=False,
        acceptedSourceNameReceiptSha256={PROOF: digest(PROOF)}, sourceSha256=proof['sourceSha256'],
        nativeRouteSourceSha256={}, nativeCodeChanged=False, nativeCodeExecuted=False,
        retainedEvidenceSha256={p: digest(p) for p in ['scripts/check_mac_compression_rows.py', 'docs/CHALLENGE_SET7_MAC_COMPRESSION_MATHEMATICS.md']})
    if mode == 'finish':
        assert not (ROOT / TARGET).exists(), 'Accepted row receipt is immutable'
        (ROOT / TARGET).write_text(json.dumps(receipt, indent=2) + '\n', encoding='utf8')
    else:
        saved = read(TARGET)
        receipt['recordedAtUtc'] = saved['recordedAtUtc']
        assert receipt == saved
    print(json.dumps(dict(passed=True, verified=mode == 'verify', acceptedChallengeIds=[49, 50, 51], deferred=[47, 48], nextChallenge=52)))


if __name__ == '__main__':
    rows(sys.argv[1])
