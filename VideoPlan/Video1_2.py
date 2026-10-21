"""Fixed XOR: complete narration, visual timing, and publication metadata."""

from pathlib import Path

from manimext.plan import Cue, VideoPlan
from Python.Set1.Solution1_2 import EXPECTED_HEX
from VideoPlan.Speech1_2 import SPEECH_BEATS

REPOSITORY = "https://github.com/GregoryMorse/cryptopals"
PREVIOUS = "https://www.youtube.com/watch?v=T0Yp43G-2Ug"
PYTHON_BITS = (
    "https://docs.python.org/3/library/stdtypes.html#bitwise-oper"
    "ations-on-integer-types"
)
CSHARP_BITS = (
    "https://learn.microsoft.com/en-us/dotnet/csharp/language-ref"
    "erence/operators/bitwise-and-shift-operators"
)
ROTATE_DOCS = (
    "https://learn.microsoft.com/en-us/dotnet/api/system.numerics"
    ".bitoperations.rotateleft?view=net-10.0"
)


def step(at, source, region, caption):
    return {"at": at, "source": source, "region": region, "caption": caption}


PLAN = VideoPlan(
    episode="1.2",
    workspace=str(Path(__file__).resolve().parents[1]),
    artifact_stem="YouTube1_2",
    title="Fixed XOR: From Bits to Proof | Cryptopals 2",
    author="Gregory Morse",
    scene="Challenge1_2",
    source_file="VideoPlan/Scenes1_2.py",
    description=(
        "Build fixed XOR from its truth table to elegant Python and C# implementations "
        "and a kernel-checked Lean 4 model. Follow every byte of the official vector, "
        "then learn shifts, masks, bit extraction, rotations, carries, signed values, "
        "and why XOR alone is not encryption.\n\n"
        "Previous episode — Hex to Base64: " + PREVIOUS + "\n"
        "Official challenge: https://cryptopals.com/sets/1/challenges/2\n"
        "Code, proofs and complete video plan: " + REPOSITORY + "\n"
        "Technical notes and legacy errata: "
        + REPOSITORY
        + "/blob/master/docs/CHALLENGE1_2.md\n"
        "Python bitwise semantics: " + PYTHON_BITS + "\n"
        "C# bitwise semantics: " + CSHARP_BITS + "\n"
        "C# standard rotations: " + ROTATE_DOCS + "\n\n"
        "The Lean proofs establish properties of the pure byte/list model, "
        "not of the Python interpreter or .NET runtime.\n"
        "Created with Manim Community. Narration: Gregory Morse."
    ),
    tags=(
        "Cryptopals",
        "cryptography",
        "XOR",
        "bitwise operators",
        "Python",
        "C#",
        "Lean 4",
        "Manim",
        "binary",
        "formal verification",
        "computer science",
    ),
    links={
        "problem": "https://cryptopals.com/sets/1/challenges/2",
        "repository": REPOSITORY,
        "python": REPOSITORY + "/blob/master/Python/Set1/Solution1_2.py",
        "csharp": REPOSITORY + "/blob/master/CSharp/Set1/Solution1_2.cs",
        "lean": REPOSITORY + "/blob/master/lean/Solution1_2.lean",
        "notes": REPOSITORY + "/blob/master/docs/CHALLENGE1_2.md",
        "previous_video": PREVIOUS,
        "python_bits": PYTHON_BITS,
        "csharp_bits": CSHARP_BITS,
        "rotations": ROTATE_DOCS,
        "manim": "https://www.manim.community/",
    },
    thumbnail={
        "headline": "XOR. THEN UNDO IT.",
        "scene": "Thumbnail1_2",
        "portrait_presets": {
            "bottom-right": {"x": 0.695, "y": 0.695, "width": 0.29, "mirror": True},
            "bottom-left": {"x": 0.015, "y": 0.695, "width": 0.29, "mirror": True},
        },
        ("portrait_direction"): (
            "The lower corners leave the title and central equation clear."
        ),
        "composition": "a XOR k XOR k = a, with 1c XOR 68 = 74 in color",
        "palette": ["#0B1020", "#55D6BE", "#F6C177", "#9CCAFB"],
    },
    pronunciation={
        "XOR": "ex-or",
        "exclusive": "ek-SKLOO-siv",
        "hexadecimal": "hek-suh-DES-uh-muhl",
        "nibble": "NIB-uhl",
        "commutative": "kuh-MYOO-tuh-tiv",
        "associative": "uh-SOH-see-uh-tiv",
        "involution": "in-vuh-LOO-shun",
        "C#": "C sharp",
        "Lean": "leen",
        "modulo": "MOD-yuh-loh",
        "ASCII": "ASS-key",
        "carry": "KAIR-ee",
        "borrow": "BOR-oh",
    },
    publication={
        "category": "Education",
        "language": "en",
        "visibility": "private",
        "made_for_kids": False,
        "playlist": "Cryptopals: 1–66",
        "license": "YouTube standard license",
        "captions": "Reviewed English SRT",
        "pinned_comment": (
            "Try XORing the result with the same mask. What comes back?\n"
            "Start the series here: "
            + PREVIOUS
            + "\nAll source and proofs: "
            + REPOSITORY
        ),
        "end_screen": "Last 20 seconds: previous episode "
        + PREVIOUS
        + "; series playlist / subscribe.",
        "cards": [
            {
                "cue": "contract",
                "label": "Previous: Hex to Base64",
                "link_key": "previous_video",
            },
            {"cue": "python", "label": "Code and proofs", "link_key": "repository"},
        ],
        "credits": "Gregory Morse; Manim Community (MIT); Cryptopals challenge authors",
        "review": [
            "Listen with headphones",
            "Confirm XOR, Lean and hexadecimal enunciation",
            "Review actual transcript against the script",
            "Check caption timing",
            "Inspect the 4K MP4 and phone-size code",
            "Pose for thumbnail",
            "Add chapters, previous-video end screen and playlist",
        ],
    },
    recording={
        "master_resolution": [3840, 2160],
        "master_fps": 60,
        "preview_resolution": [1280, 720],
        "preview_fps": 30,
        "webcam_default": True,
        "webcam_preferred_device": "NVIDIA Broadcast",
        "webcam_matte": {
            "type": "chroma_key",
            "color": "#00ff00",
            "similarity": 0.12,
            "blend": 0.08,
            "spill": 0.5,
        },
        "webcam_resolution": "maximum native mode, actual dimensions shown",
        "webcam_segment_seconds": 20,
        "webcam_corner": "bottom-right",
        "webcam_width_fraction": 0.2,
        "webcam_margin_px": 24,
        "pacing": "Linear within each cue; estimated reading, not speech tracking",
        "code_layout": "One language at a time; at most eight source lines per page",
    },
    presentation={
        "brand": "CRYPTOPALS / STUDIO",
        "episode_label": "EPISODE 02",
        "heading": "XOR. Then undo it.",
        "film_brand": "CRYPTOPALS / 02",
        "film_footer": "Gregory Morse · github.com/GregoryMorse/cryptopals",
        "reference_cues": {
            "contract": "problem",
            "shifts": "python_bits",
            "signed": "csharp_bits",
            "rotation": "rotations",
            "outro": "previous_video",
        },
        "tool_environment": {
            "ELAN_HOME": ".tools/elan",
            "DOTNET_CLI_HOME": ".tools/dotnet",
        },
        "tool_paths": [".tools/elan/bin", "~/.elan/bin"],
    },
    programs={
        "python": {
            "command": ["{python}", "-m", "Python.Set1.Solution1_2"],
            "sources": ["Python/Set1/Solution1_2.py", "Python/Set1/Solution1_1.py"],
            "expected_stdout": EXPECTED_HEX,
        },
        "csharp": {
            "command": [
                "dotnet",
                "run",
                "--project",
                "CSharp",
                "--no-restore",
                "--",
                "1.2",
            ],
            "sources": [
                "CSharp/Set1/Solution1_2.cs",
                "CSharp/Program.cs",
                "CSharp/Set1/Runner.cs",
                "CSharp/Runner.cs",
            ],
            "expected_stdout": EXPECTED_HEX,
        },
        "lean": {
            "command": ["lake", "env", "lean", "--run", "Runner.lean", "1.2"],
            "cwd": "lean",
            "sources": ["lean/Solution1_2.lean", "lean/Hex.lean", "lean/Runner.lean"],
            "expected_stdout": EXPECTED_HEX,
        },
    },
    visuals={
        "speech_beats": SPEECH_BEATS,
        "entrance": {
            "max_lines_per_page": 8,
            "style": "Tilted drop; progressive source reveal",
        },
        "truth": {"highlight_at": [8, 15, 22, 29]},
        "byte": {"reveal_at": [8, 12, 16, 20, 24, 28, 32, 36]},
        "vector": {"page_at": [1, 14, 27], "bytes_per_page": 6},
        "python": {
            "language": "python",
            "terminal_at": 54,
            "terminal_command": "python -m Python.Set1.Solution1_2",
            "steps": [
                step(
                    1,
                    "Python/Set1/Solution1_2.py",
                    "program-input",
                    "1 / The official vector",
                ),
                step(
                    13,
                    "Python/Set1/Solution1_2.py",
                    "primitive",
                    "2 / Strict byte pairing",
                ),
                step(
                    28,
                    "Python/Set1/Solution1_2.py",
                    "conversion",
                    "3 / Decode at the boundary",
                ),
                step(
                    39,
                    "Python/Set1/Solution1_2.py",
                    "program-entry",
                    "4 / challenge2 and main",
                ),
            ],
        },
        "csharp": {
            "language": "csharp",
            "terminal_at": 70,
            "terminal_command": "dotnet run --project CSharp -- 1.2",
            "steps": [
                step(
                    1,
                    "CSharp/Set1/Solution1_2.cs",
                    "program-input",
                    "1 / Solution1_2 constants",
                ),
                step(
                    13,
                    "CSharp/Set1/Solution1_2.cs",
                    "primitive",
                    "2 / Guard, allocate, XOR",
                ),
                step(
                    35,
                    "CSharp/Set1/Solution1_2.cs",
                    "conversion",
                    "3 / The hex boundary",
                ),
                step(
                    47,
                    "CSharp/Set1/Solution1_2.cs",
                    "challenge",
                    "4 / Check the expected result",
                ),
                step(
                    54,
                    "CSharp/Program.cs",
                    "main-signature",
                    "5 / The Main entry point",
                ),
                step(
                    58,
                    "CSharp/Set1/Runner.cs",
                    "challenge2-entry",
                    "6 / Select, check, print",
                ),
            ],
        },
        "rotation": {
            "language": "python",
            "terminal_at": 51,
            "terminal": False,
            "steps": [
                step(25, "VideoPlan/Examples1_2.py", "rotate", "Normalize, wrap, mask")
            ],
        },
        "lean_model": {
            "language": "lean",
            "terminal_at": 46,
            "terminal": False,
            "steps": [
                step(1, "lean/Solution1_2.lean", "primitive", "1 / Bytes are BitVec 8"),
                step(
                    24,
                    "lean/Solution1_2.lean",
                    "conversion",
                    "2 / Failure is an explicit Option",
                ),
            ],
        },
        "lean_proof": {
            "language": "lean",
            "terminal_at": 42,
            "terminal": False,
            "steps": [
                step(
                    1,
                    "lean/Solution1_2.lean",
                    "byte-proof",
                    "1 / Every byte and every mask",
                ),
                step(
                    18,
                    "lean/Solution1_2.lean",
                    "list-proof",
                    "2 / Cancellation lifts to buffers",
                ),
            ],
        },
        "lean_run": {
            "language": "lean",
            "terminal_at": 47,
            "terminal_command": "lake env lean --run Runner.lean 1.2",
            "steps": [
                step(
                    1,
                    "lean/Solution1_2.lean",
                    "vector-proof",
                    "1 / Kernel-check the complete vector",
                ),
                step(
                    13,
                    "lean/Solution1_2.lean",
                    "program-entry",
                    "2 / challenge2 and IO",
                ),
                step(
                    40,
                    "lean/Runner.lean",
                    "main",
                    "3 / The executable entry point",
                ),
            ],
        },
    },
    cues=(
        Cue(
            "intro",
            "One operation. Its own inverse.",
            28,
            (
                "Last time, we changed how bytes were written. This time, we "
                "change the bytes themselves. Our operation is exclusive OR, "
                "usually pronounced ex-or. It combines two bits and returns "
                "one when they are different. Apply the same mask twice, and "
                "the original comes back. That tiny rule connects an elegant "
                "programming solution to binary arithmetic, formal proof, and"
                " some of the most important mistakes in cryptography. "
            ),
            "Large XOR symbol; 1c XOR 68 becomes 74; the same mask returns 1c.",
        ),
        Cue(
            "contract",
            "Decode. XOR. Encode.",
            40,
            (
                "The official challenge gives two hexadecimal strings and "
                "asks us to XOR buffers of equal length. Each pair of hex "
                "digits is one byte. These inputs have eighteen bytes each. "
                "We decode both strings, pair the bytes at the same position,"
                " XOR each pair, and write the result as lowercase hex. Empty"
                " buffers are valid. Unequal lengths are an error: silently "
                "truncating would lose information. We will reject malformed "
                "hex consistently too. The official problem and all source "
                "files are linked below. If hex is new to you, the first "
                "episode explains that boundary. "
            ),
            (
                "Three source-backed hex rows, then a bytes-only pipeline and"
                " length contract."
            ),
        ),
        Cue(
            "truth",
            "XOR means different",
            38,
            (
                "There are only four possible pairs of bits. Zero with zero "
                "gives zero. Zero with one gives one. One with zero also "
                "gives one. One with one gives zero. That last row separates "
                "exclusive OR from ordinary OR. Think of the second bit as a "
                "switch: zero leaves the first bit alone; one flips it. "
                "Algebraically, XOR is addition modulo two. One plus one is "
                "two, and its remainder modulo two is zero. There is no carry"
                " to the next column. "
            ),
            (
                "Highlight the four truth-table rows in order; connect XOR to"
                " addition modulo two."
            ),
        ),
        Cue(
            "logic",
            "AND, OR, NOT: the neighboring tools",
            40,
            (
                "AND is one only when both bits are one. For bits, that is "
                "ordinary multiplication. OR is one when either bit is one, "
                "including the case where both are one. NOT flips a bit. In "
                "Python and C sharp, ampersand, vertical bar, caret, and "
                "tilde spell bitwise AND, OR, XOR, and NOT. They act "
                "independently on corresponding bit positions. Keep their "
                "mathematical symbols distinct: the wedge means AND, while "
                "the circled plus means XOR. We will return to NOT when fixed"
                " width and signed numbers become important. "
            ),
            "Separate readable AND and OR truth tables, then syntax and NOT.",
        ),
        Cue(
            "byte",
            "One byte, eight independent decisions",
            46,
            (
                "Let us compute the first output byte. Hex one C is binary "
                "zero zero zero one one one zero zero. Hex six eight is zero "
                "one one zero one zero zero zero. Place them in eight aligned"
                " columns. Equal bits produce zero; different bits produce "
                "one. Reading from left to right, the output is zero one one "
                "one zero one zero zero. Its high nibble is seven and its low"
                " nibble is four: hex seven four. That is decimal one hundred"
                " and sixteen, or lowercase T in ASCII. Text is just an "
                "optional interpretation of this byte. "
            ),
            (
                "Animate each result bit with a paired-column highlight; "
                "assemble 0x74 and lowercase t."
            ),
        ),
        Cue(
            "vector",
            "Every byte of the official answer",
            42,
            (
                "Now repeat exactly the same operation at every position. "
                "Here are the first six pairs, then the next six, then the "
                "final six. Leading zeroes matter: each result is still a "
                "full byte. We never XOR the printed hex characters. We XOR "
                "their decoded byte values. Concatenating the eighteen result"
                " bytes gives the exact hexadecimal answer from the "
                "challenge. This particular result spells, the kid don't "
                "play, in ASCII. An arbitrary result might contain zero bytes"
                " or invalid text, so the algorithm must stay byte based. "
            ),
            (
                "Three six-byte close-ups reveal all 18 pairs and output "
                "characters; finish with full answer."
            ),
        ),
        Cue(
            "algebra",
            "Why the same mask undoes XOR",
            38,
            (
                "XOR is commutative: swapping the operands changes nothing. "
                "It is associative: parentheses can move without changing the"
                " result. A value XOR zero is itself, and a value XOR itself "
                "is zero. Put those facts together. Start with A, XOR a mask "
                "K, then XOR K again. Reassociate the expression. The two "
                "copies of K cancel, leaving A XOR zero, which is A. This is "
                "an involution: the same operation runs both forward and "
                "backward. Later, Lean will check that reasoning for every "
                "possible byte and every equal-length buffer. "
            ),
            (
                "Typeset identities, then animate reassociation and "
                "cancellation in three stages."
            ),
        ),
        Cue(
            "python",
            "Python: strict, small, runnable",
            62,
            (
                "The Python file begins with the official input and expected "
                "result. The primitive accepts bytes and returns fresh bytes."
                " A generator computes A caret B for each pair. The important"
                " detail is strict equals True in zip. Ordinary zip stops at "
                "the shorter input; strict zip raises an error instead. That "
                "makes our equal-length contract executable. The hex wrapper "
                "uses the shared strict decoder from challenge one, applies "
                "the primitive, then calls hex for lowercase output. Finally,"
                " challenge two compares the answer with the expected string."
                " Main checks the comparison and prints the result, while the"
                " name guard keeps the module importable. This terminal "
                "output comes from running the actual file, with its source "
                "hashes checked before rendering. "
            ),
            (
                "Tilted real-source cards reveal constants, primitive, "
                "wrapper, challenge2/main; verified terminal."
            ),
        ),
        Cue(
            "csharp",
            "C#: the same contract, explicit storage",
            78,
            (
                "The C sharp solution has the same three constants. Its "
                "primitive accepts two read-only spans of bytes, so the "
                "inputs need not be copied just to read them. First, guard "
                "their lengths. Then allocate one result array and fill it "
                "with the XOR of matching bytes. C sharp promotes these small"
                " integer operands to int for the operation. XOR cannot set a"
                " bit above the original eight positions, so casting the "
                "result back to byte is exact. The wrapper decodes both hex "
                "strings and uses ToHexStringLower for the display boundary. "
                "Challenge two performs the comparison. The separate Program "
                "class owns Main and command selection. This branch selects "
                "challenge one point two, checks it, prints the answer, and "
                "returns a successful exit code. Keeping the byte primitive "
                "separate makes it easy to reuse and test. The terminal shows"
                " the same verified answer as Python. "
            ),
            (
                "Large source pages show every relevant method and the Main "
                "branch; terminal below."
            ),
        ),
        Cue(
            "tests",
            "Examples, exhaustive bytes, and properties",
            38,
            (
                "The official vector alone cannot catch every mistake. We "
                "test empty inputs and reject unequal lengths in both "
                "directions. Malformed hex must fail. For all sixty-five "
                "thousand five hundred and thirty-six pairs of byte values, "
                "the result must match the bitwise operation. For longer "
                "buffers, we check output length, symmetry, cancellation with"
                " the same mask, and that neither input was changed. Random "
                "examples cover many lengths. These tests protect the "
                "implementations. The proof will establish general properties"
                " of a separate mathematical model. "
            ),
            (
                "Progressive checklist; distinguish exhaustive byte pairs, "
                "buffer properties, and model proof."
            ),
        ),
        Cue(
            "shifts",
            "Shifts and powers of two",
            42,
            (
                "Shifting left moves bits toward higher positions. For a "
                "nonnegative integer, each place multiplies its value by two."
                " Shifting right moves bits toward lower positions and "
                "discards the low bits, giving floor division by a power of "
                "two. For thirteen, shifting left by two gives fifty-two. "
                "Shifting right by two gives three, with a remainder of one. "
                "In a fixed-width word, left shifts can discard high bits "
                "too. A shift is not a rotation. These facts explain "
                "multiplication and division by powers of two; signed values "
                "need separate care. "
            ),
            (
                "Animate 00001101 to 00110100 and 00000011; multiplication, "
                "quotient and remainder."
            ),
        ),
        Cue(
            "masks",
            "Low, high, and middle bits",
            44,
            (
                "A mask of N low ones is two to the N minus one. AND with "
                "that mask keeps the low N bits, which is also remainder "
                "modulo two to the N for a nonnegative integer. To extract a "
                "field, count its offset from the right, starting at zero. "
                "Shift right by that offset, then mask the desired width. For"
                " binary one zero one one zero one one zero, offset three and"
                " width three extract one one zero, or six. Masking the "
                "aligned field first gives the same answer. High bits are "
                "another field. Declaring where offsets start prevents a "
                "subtle indexing mistake in the old animation. "
            ),
            (
                "Colored field in 10110110; correct shift-and-mask and "
                "aligned-mask formulas; MSB conversion."
            ),
        ),
        Cue(
            "bitops",
            "Set, clear, flip, inspect",
            36,
            (
                "One shifted left by P selects bit P. OR with that single-bit"
                " mask sets the bit. AND with the inverted mask clears it. "
                "XOR flips it. To inspect the bit, shift right by P and AND "
                "with one. Our example starts at binary one zero one zero. At"
                " position two, setting produces one one one zero, clearing "
                "leaves one zero one zero, and flipping produces one one one "
                "zero. The other positions are untouched. AND with zero "
                "clears everything, and AND with itself changes nothing; a "
                "zero test simply compares the value with zero. "
            ),
            "Four separate formulas and 4-bit examples; bit P counted from LSB.",
        ),
        Cue(
            "rotation",
            "Rotation wraps; width is part of the contract",
            54,
            (
                "A rotation keeps the bits that a shift would throw away and "
                "wraps them around the other end. At width eight, rotating "
                "one zero zero one zero one one zero left by three gives one "
                "zero one one zero one zero zero. A right rotation undoes it."
                " The width must be measured in bits, not bytes. Normalize "
                "the count modulo that width, restrict the input to the "
                "width, combine the two shifts, and mask the result. A count "
                "of zero or eight is the identity. Here is executable Python "
                "with those rules. For production C sharp with thirty-two or "
                "sixty-four bits, use BitOperations.RotateLeft or RotateRight"
                " rather than maintaining a handwritten version. "
            ),
            (
                "Wrapped colored bits, left/right formulas, then actual "
                "normalized Python function."
            ),
        ),
        Cue(
            "arithmetic",
            "Where arithmetic and bit logic meet",
            48,
            (
                "For one column, adding two bits gives XOR as the sum bit and"
                " AND as the carry bit. Across a word, carries travel to "
                "higher columns. An educational addition loop repeatedly XORs"
                " the operands and shifts their AND left, until no carry "
                "remains. It needs a fixed- width mask if you want "
                "fixed-width behavior. When two nonnegative values have no "
                "overlapping one bits, there are no carries: OR, XOR, and "
                "addition agree. Otherwise they do not. Unsigned overflow "
                "asks whether the sum exceeds the chosen width. Unsigned "
                "borrow asks whether the left operand is smaller than the "
                "right. Signed overflow is a different condition. Increment "
                "and decrement are simply addition and subtraction of one; "
                "bitwise tricks are not automatically faster. "
            ),
            (
                "Half-adder equations, carry propagation 7+1, disjoint-bit "
                "identity, unsigned carry/borrow."
            ),
        ),
        Cue(
            "signed",
            "NOT, negatives, and comparison traps",
            42,
            (
                "Python integers have no fixed machine width. Its bitwise NOT"
                " of five is negative six, because NOT X equals negative X "
                "minus one. For an eight-bit complement, mask the result with"
                " two hundred and fifty-five. Two's-complement negation is "
                "NOT X plus one, interpreted modulo the chosen word size. "
                "Python right shift of a negative integer is floor division; "
                "C sharp signed right shift propagates the sign, while "
                "unsigned right shift fills with zero. C sharp also masks "
                "shift counts according to the promoted operand width. "
                "Finally, subtracting two fixed-width signed values can "
                "overflow. Use the comparison operator instead of treating "
                "the sign of their difference as a universal ordering test. "
            ),
            (
                "Language-specific examples; fixed-width negation and "
                "overflowing comparison counterexample."
            ),
        ),
        Cue(
            "complexity",
            "Count bytes, not imagined CPU cycles",
            34,
            (
                "Our fixed XOR reads each input byte once and writes one "
                "result byte. For N bytes, that is linear time and linear "
                "space for the returned buffer. The extra bookkeeping is "
                "constant size. A bounded machine word can be treated as a "
                "constant-size operation in the usual algorithmic model. A "
                "growing Python integer is different: work depends on how "
                "many internal digits are needed. CPU instructions, "
                "vectorization, caches, and language overhead matter in "
                "practice. There is no universal promise that a bitwise "
                "expression takes one cycle or that a handwritten bit trick "
                "beats ordinary arithmetic. "
            ),
            "n byte pairs mapped to n outputs; precise cost model, no one-cycle claim.",
        ),
        Cue(
            "lean_model",
            "Lean 4: bytes and explicit failure",
            48,
            (
                "Our Lean model uses BitVec eight for a byte. Every value has"
                " exactly eight bits. The raw helper zips two lists with "
                "bitwise XOR, but the public fixed XOR function first checks "
                "their lengths. Equal lengths return some result; a mismatch "
                "returns none. That guard prevents the truncation that list "
                "zip would otherwise allow. The hex wrapper uses the shared "
                "strict hex decoder, runs fixed XOR, and encodes the bytes. "
                "The optional result carries failure through the whole "
                "pipeline. These are executable definitions, and they are the"
                " definitions that our theorems describe. "
            ),
            (
                "Show actual List.zipWith, guarded Option primitive, and hex "
                "wrapper from Lean source."
            ),
        ),
        Cue(
            "lean_proof",
            "Prove cancellation for every buffer",
            44,
            (
                "First, prove that a byte XOR a mask XOR the same mask equals"
                " the byte. Reassociate, then simplify the mask XOR itself "
                "and the remaining zero. Next, lift that fact through equal- "
                "length lists by induction. The output length stays the same,"
                " so the second guard succeeds too. This theorem states the "
                "complete cancellation property of the guarded buffer "
                "operation. We also prove symmetry and rejection of unequal "
                "lengths. Lean checks these proofs in its kernel. They use "
                "Lean's standard logical foundations, with no added axioms, "
                "sorry placeholders, or native-decide shortcuts. "
            ),
            (
                "Actual byte theorem and list theorem revealed in chunks; "
                "model scope on screen."
            ),
        ),
        Cue(
            "lean_run",
            "The proof is executable too",
            54,
            (
                "The official vector has a separate theorem: the computed hex"
                " result equals the expected answer. By decide evaluates a "
                "decidable proposition and supplies a proof checked by the "
                "kernel. It is not just a printed assertion. The executable "
                "challenge two also compares the result, and its IO function "
                "handles failure or prints the answer. Main calls that "
                "function. Running the Lean file gives the same thirty-six "
                "hex digits as the Python and C sharp programs. The terminal "
                "is real output from that run. Keep the scope precise: these "
                "proofs establish properties of this pure model; they do not "
                "certify the host language implementations or their runtimes."
                " "
            ),
            "Show kernel-checked vector, challenge2, run/main, and actual Lean stdout.",
        ),
        Cue(
            "security",
            "A useful primitive is not a complete cipher",
            32,
            (
                "XOR is reversible, but reversibility alone does not provide "
                "secrecy. If the mask is known, anyone can undo it. If a mask"
                " is reused, XORing the two ciphertexts cancels that mask and"
                " exposes the XOR of the two plaintexts. You can see the "
                "cancellation directly in the algebra. We will meet that "
                "failure again in later challenges. Next time, a single "
                "unknown byte will be the key, and we will rank candidate "
                "plaintexts rather than pretending every readable result is "
                "automatically correct. "
            ),
            (
                "Known-mask recovery and repeated-mask cancellation; tease "
                "single-byte XOR."
            ),
        ),
        Cue(
            "outro",
            "Small solution. Strong foundations.",
            24,
            (
                "Decode at the boundary. XOR equal-length raw buffers. Encode"
                " the answer for display. That solves fixed XOR. The deeper "
                "tools are the truth table, cancellation, careful word "
                "widths, and a clear distinction between tests and proof. The"
                " source, Lean model, technical notes, and official "
                "references are linked below. Start with the previous episode"
                " if you want to revisit hex and bytes. Next is single-byte "
                "XOR. "
            ),
            "Verified answer, repository and previous-video end-screen space.",
        ),
    ),
)
