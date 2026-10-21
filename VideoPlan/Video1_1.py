"""Challenge 1: the complete script, visual direction, and YouTube metadata.

The renderer extracts code from the real solution files. The studio and chapter
timestamps use this plan. Planned narration is never labeled as a transcript.
"""

from pathlib import Path

from manimext.plan import Cue, VideoPlan
from Python.Set1.Solution1_1 import EXPECTED_BASE64

REPOSITORY = "https://github.com/GregoryMorse/cryptopals"

PLAN = VideoPlan(
    episode="1.1",
    workspace=str(Path(__file__).resolve().parents[1]),
    presentation={
        "brand": "CRYPTOPALS / STUDIO",
        "episode_label": "EPISODE 01",
        "heading": "Same bytes. New alphabet.",
        "reference_cues": {"reference": "specification"},
        "tool_paths": [".tools/elan/bin", "~/.elan/bin"],
        "tool_environment": {
            "ELAN_HOME": ".tools/elan",
            "DOTNET_CLI_HOME": ".tools/dotnet",
        },
    },
    programs={
        "python": {
            "command": ["{python}", "-m", "Python.Set1.Solution1_1"],
            "sources": ["Python/Set1/Solution1_1.py"],
            "expected_stdout": EXPECTED_BASE64,
        },
        "csharp": {
            "command": [
                "dotnet",
                "run",
                "--project",
                "CSharp",
                "--no-restore",
                "--",
                "1.1",
            ],
            "sources": [
                "CSharp/Set1/Solution1_1.cs",
                "CSharp/Program.cs",
                "CSharp/Set1/Runner.cs",
                "CSharp/Runner.cs",
            ],
            "expected_stdout": EXPECTED_BASE64,
        },
        "lean": {
            "command": ["lake", "env", "lean", "--run", "Runner.lean", "1.1"],
            "cwd": "lean",
            "sources": ["lean/Solution1_1.lean", "lean/Hex.lean", "lean/Runner.lean"],
            "expected_stdout": EXPECTED_BASE64,
        },
    },
    title="Hex to Base64, Beautifully Explained | Cryptopals 1",
    author="Gregory Morse",
    scene="Challenge1_1",
    source_file="VideoPlan/Scenes1_1.py",
    description=(
        "One byte stream. Two representations. Solve Cryptopals challenge 1 in "
        "Python and C#, animate the bit regrouping, handle padding and arbitrary "
        "binary data, and check the arithmetic in Lean 4.\n\n"
        "Code, proof, video plan: " + REPOSITORY + "\n"
        "Problem: https://cryptopals.com/sets/1/challenges/1\n"
        "Specification: https://www.rfc-editor.org/info/rfc4648/\n\n"
        "Created with Manim Community. Narration: Gregory Morse."
    ),
    tags=(
        "Cryptopals",
        "cryptography",
        "Base64",
        "hexadecimal",
        "Python",
        "C#",
        "Manim",
        "Lean 4",
        "encoding",
        "computer science",
    ),
    links={
        "problem": "https://cryptopals.com/sets/1/challenges/1",
        "repository": REPOSITORY,
        "python": REPOSITORY + "/blob/master/Python/Set1/Solution1_1.py",
        "csharp": REPOSITORY + "/blob/master/CSharp/Set1/Solution1_1.cs",
        "lean": REPOSITORY + "/blob/master/lean/Solution1_1.lean",
        "specification": "https://www.rfc-editor.org/info/rfc4648/",
        "manim": "https://www.manim.community/",
        "published_video": "https://www.youtube.com/watch?v=T0Yp43G-2Ug",
    },
    thumbnail={
        "headline": "SAME BYTES. NEW ALPHABET.",
        "scene": "Thumbnail1_1",
        "portrait_presets": {
            "bottom-right": {"x": 0.695, "y": 0.695, "width": 0.29, "mirror": True},
            "bottom-left": {"x": 0.015, "y": 0.695, "width": 0.29, "mirror": True},
        },
        "portrait_direction": (
            "Lower corners leave the title, byte cards and language footer readable. "
            "Drag the body to move; drag a corner to resize at 16:9."
        ),
        "composition": "49 27 6d → 010010 010010 011101 101101 → SSdt",
        "palette": ["#0B1020", "#55D6BE", "#F6C177", "#9CCAFB"],
    },
    pronunciation={
        "hexadecimal": "hek-suh-DES-uh-muhl",
        "Base64": "base sixty-four",
        "nibble": "NIB-uhl",
        "ASCII": "ASS-key",
        "Lean": "leen",
        "C#": "C sharp",
        "RFC": "R F C",
    },
    publication={
        "published_video": "https://www.youtube.com/watch?v=T0Yp43G-2Ug",
        "published_visibility": "public",
        "published_take": "20261005T172615Z-ad755530",
        "category": "Education",
        "language": "en",
        "visibility": "private",
        "made_for_kids": False,
        "playlist": "Cryptopals: 1–66",
        "license": "YouTube standard license",
        "captions": "Reviewed English SRT",
        "pinned_comment": "Which explanation helped most: the bits, code, or proof?",
        "end_screen": "Repository link; next episode: Fixed XOR, when available",
        "cards": [{"cue": "python", "label": "Source code", "link_key": "repository"}],
        "credits": "Gregory Morse; Manim Community (MIT); Cryptopals challenge authors",
        "review": [
            "Listen with headphones",
            "Check technical terms and case",
            "Review actual transcript",
            "Check caption timing",
            "Inspect 4K export and phone-size playback",
            "Add thumbnail and chapters",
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
        "code_layout": "One language at a time; large pages for mobile",
    },
    visuals={
        "reference": {
            "page_at": [4, 13, 22, 31],
            "page_indices": [0, 16, 32, 48],
            "source": "https://www.rfc-editor.org/info/rfc4648/",
            "standard_section": "4 / Table 1",
            "highlight_indices": [0, 26, 45, 63],
            "layout": "Complete table, then 16-index close-ups for mobile",
        },
        "python_program": {
            "steps": [
                {
                    "at": 1,
                    "source": "Python/Set1/Solution1_1.py",
                    "regions": ["program-input"],
                    "caption": "1 / Input and expected output",
                },
                {
                    "at": 11,
                    "source": "Python/Set1/Solution1_1.py",
                    "regions": ["program-conversion"],
                    "caption": "2 / The byte boundary",
                },
                {
                    "at": 22,
                    "source": "Python/Set1/Solution1_1.py",
                    "regions": ["program-entry"],
                    "caption": "3 / challenge1 and main",
                },
            ],
            "language": "python",
            "terminal_at": 31,
            "terminal_command": "python -m Python.Set1.Solution1_1",
        },
        "csharp_program": {
            "steps": [
                {
                    "at": 1,
                    "source": "CSharp/Set1/Solution1_1.cs",
                    "regions": ["program-input"],
                    "caption": "1 / Solution1_1 constants",
                },
                {
                    "at": 9,
                    "source": "CSharp/Set1/Solution1_1.cs",
                    "regions": ["library", "challenge"],
                    "caption": "2 / Conversion and Challenge1",
                },
                {
                    "at": 17,
                    "source": "CSharp/Program.cs",
                    "regions": ["main"],
                    "caption": "3 / Program.Main",
                },
                {
                    "at": 23,
                    "source": "CSharp/Set1/Runner.cs",
                    "regions": ["challenge1-entry"],
                    "caption": "4 / The shared set runner prints the result",
                },
            ],
            "language": "csharp",
            "terminal_at": 27,
            "terminal_command": "dotnet run --project CSharp -- 1.1",
        },
        "lean_program": {
            "steps": [
                {
                    "at": 1,
                    "source": "lean/Solution1_1.lean",
                    "regions": ["conversion", "program-input"],
                    "caption": "1 / The model's typed boundary",
                },
                {
                    "at": 10,
                    "source": "lean/Solution1_1.lean",
                    "regions": ["runtime"],
                    "caption": "2 / challenge1 and IO run",
                },
            ],
            "language": "lean",
            "terminal_at": 22,
            "terminal_command": "lake env lean --run Runner.lean 1.1",
        },
        "manual": {
            "steps": [
                {
                    "at": 1,
                    "source": "Python/Set1/Solution1_1.py",
                    "regions": ["manual"],
                    "caption": "The educational encoder / source in reading order",
                }
            ],
            "language": "python",
            "terminal_at": 35,
            "terminal": False,
            "reveal_at": [1, 8, 17, 27],
            "line_groups": [[1, 3], [4, 6], [7, 9], [10, 11]],
            "entrance": "tilted drop; fade and slide each group",
        },
        "entrance": {
            "duration": 0.7,
            "max_lines_per_page": 7,
            "tilt_degrees": 5,
            "depth_tilt_degrees": 12,
            "description": "Tilted card drop with a restrained shadow",
            "reveal_fractions": [0, 0.35, 0.65],
        },
    },
    cues=(
        Cue(
            "hook",
            "Same bytes. Different alphabets.",
            18,
            (
                "These two strings look completely different. But they describe "
                "exactly the same bytes. Today we will turn hexadecimal into "
                "Base64, write elegant Python and C sharp solutions, and see "
                "precisely why the conversion works."
            ),
            "Reveal hex and Base64, then converge onto the same byte stream.",
        ),
        Cue(
            "problem",
            "The challenge",
            26,
            (
                "Cryptopals gives us this hexadecimal string and asks for this "
                "exact Base64 result. Its guiding rule is crucial: work with raw "
                "bytes. Encoded strings belong at the boundaries. This is an "
                "encoding problem. There is no key, and no secrecy. The answer "
                "must preserve every bit of the input."
            ),
            "Show the complete official input and expected output, with byte count.",
        ),
        Cue(
            "hex",
            "Hex: four bits per digit",
            30,
            (
                "A hexadecimal digit represents four bits, often called a nibble."
                " Two digits represent one byte. Four nine is hexadecimal forty-"
                "nine, or decimal seventy-three. Its binary form is zero one zero"
                " zero, one zero zero one. Reading pairs gives the first three "
                "bytes: four nine, two seven, six D. Keep those bytes in that "
                "order."
            ),
            "Animate hex pairs into nibbles, then join them into bytes.",
        ),
        Cue(
            "bits",
            "Three bytes become four symbols",
            32,
            (
                "Three bytes contain twenty-four bits. Base64 groups those same "
                "bits six at a time. Twenty-four divides evenly into four groups "
                "of six. The byte boundaries move, but the bit order never "
                "changes. These groups represent the numbers eighteen, eighteen, "
                "twenty-nine, and forty-five. Now we need an alphabet with sixty-"
                "four symbols."
            ),
            "Repartition a 3 by 8 grid into a 4 by 6 grid, preserving colored bits.",
        ),
        Cue(
            "alphabet",
            "Indices become characters",
            25,
            (
                "The standard alphabet starts with uppercase letters, then "
                "lowercase letters, then digits, plus and slash. Counting starts "
                "at zero. Index eighteen is uppercase S. Twenty-nine is lowercase"
                " D. Forty-five is lowercase T. Our first three bytes therefore "
                "become S S d t. Base64 is case sensitive: lowercase D and "
                "uppercase D are different."
            ),
            "Highlight 18 to S, 29 to d, 45 to t; assemble SSdt.",
        ),
        Cue(
            "reference",
            "The complete Base64 reference",
            46,
            (
                "Here is the complete reference table from R F C "
                "forty-six forty-eight, "
                "section four. The official source is linked on screen. "
                "Each row gives the decimal "
                "index, its six-bit binary expansion, and the Base64 character. "
                "Zero is six zero bits and uppercase A. Twenty-six begins the "
                "lowercase letters. Fifty-two begins the digits. The final two "
                "indices, sixty-two and sixty-three, are plus and slash. Notice "
                "that equals is absent: it marks padding and never represents a "
                "six-bit value. You can pause here and use this as a lookup table."
            ),
            "Four readable columns of sixteen rows; highlight alphabet boundaries.",
        ),
        Cue(
            "equations",
            "The exact bit arithmetic",
            32,
            (
                "Pack three bytes into one twenty-four-bit word, with the first "
                "byte at the most significant end. Shift right by eighteen, "
                "twelve, six, and zero bits. Mask each result with sixty-three to"
                " keep six bits. Equivalently, divide by the corresponding power "
                "of two and take the remainder modulo sixty-four. These formulas "
                "are exactly what our educational encoder implements."
            ),
            "Typeset packing and four extraction formulas in LaTeX.",
        ),
        Cue(
            "padding",
            "Padding does not add payload bytes",
            33,
            (
                "What if the input ends after one or two bytes? Fill the missing "
                "bits with zeros to compute the final symbols. One remaining byte"
                " produces two symbols followed by two equals signs. Two "
                "remaining bytes produce three symbols followed by one equals "
                "sign. The equals sign is padding, not a member of the sixty-"
                "four-character alphabet. Our challenge has forty-eight bytes, so"
                " it needs no padding."
            ),
            "Show f to Zg==, fo to Zm8=, foo to Zm9v with zero pad bits.",
        ),
        Cue(
            "python",
            "Python: the elegant solution",
            25,
            (
                "Decode the hexadecimal into bytes. Then Base64-encode those "
                "bytes. Python returns ASCII bytes for the encoded output, so we "
                "decode that representation as ASCII for display. We never decode"
                " the payload as text. Our hex helper rejects malformed pairs and"
                " whitespace so the Python and C sharp interfaces agree."
            ),
            "Show the actual Python library function and strict input helper.",
        ),
        Cue(
            "python_program",
            "Python: from the vector to main",
            38,
            (
                "Now let us see the runnable Python program in pieces. First, "
                "the input and expected result are ordinary string constants. "
                "Next, the strict hex decoder feeds the Base64 conversion we just "
                "discussed. Finally, challenge one compares the actual result "
                "with the official answer. Main checks that comparison and prints "
                "the result. The name guard makes this file both importable and "
                "executable. Run the module in a terminal: the exact sixty-four "
                "characters appear, and the process exits successfully."
            ),
            (
                "Tilted code cards reveal input, conversion and challenge1/main "
                "in narration order; show verified terminal stdout."
            ),
        ),
        Cue(
            "csharp",
            "C#: the same composition",
            20,
            (
                "In C sharp, FromHexString gives us a byte array, and "
                "ToBase64String encodes it directly. The entire conversion is "
                "this composition. Both languages have the same shape: "
                "hexadecimal to bytes, then bytes to Base64. The standard library"
                " is the right choice for application code."
            ),
            "Show the actual C# library method at large scale.",
        ),
        Cue(
            "csharp_program",
            "C#: the solution and entry point",
            34,
            (
                "The C sharp program follows the same structure. Its solution "
                "class owns the input, expected output, and conversion. Challenge "
                "one performs the exact comparison. The separate Program class "
                "owns Main, command selection, and console output. This keeps "
                "the algorithm independent of the executable. We can run the "
                "challenge normally or select the test runner. Here is the "
                "ordinary run: the same Base64 string, with a successful exit. "
                "These panels come from the source files we actually compile."
            ),
            (
                "Reveal constants, methods and Program.Main in source cards; "
                "slide in the real dotnet result."
            ),
        ),
        Cue(
            "manual",
            "Build it once to understand it",
            37,
            (
                "For learning, here is the algorithm without a Base64 library. "
                "Take three bytes, pack them into a word, and extract four "
                "indices. Look up the corresponding alphabet characters. For a "
                "short final chunk, retain only the meaningful characters and "
                "append the equals signs. Notice how the loop never depends on "
                "readable text. A zero byte and a byte with all eight bits set "
                "are handled just as naturally."
            ),
            "Highlight chunking, packing, extraction, and padding in real source.",
        ),
        Cue(
            "tests",
            "Test the boundaries",
            28,
            (
                "The official example is one test. The subtle cases are empty "
                "input, every possible byte value, and lengths on both sides of a"
                " three-byte boundary. We also check the published R F C vectors "
                "and compare the educational encoder with the standard library. "
                "Malformed hexadecimal is rejected explicitly. Neither encoder "
                "inserts line breaks."
            ),
            (
                "Present RFC vectors, all byte values, length boundaries, and "
                "invalid inputs."
            ),
        ),
        Cue(
            "proof",
            "Why the regrouping is lossless",
            32,
            (
                "Testing checks examples. A proof can check the arithmetic for "
                "every valid byte triple. In Lean, we show that extracting four "
                "six-bit digits and recombining them gives the original word. We "
                "also prove the digit bounds and hex nibble reconstruction, and "
                "check the complete challenge result. This proof describes our "
                "mathematical model; it does not verify the Python interpreter or"
                " the dot net runtime."
            ),
            "Show the real Lean block theorem and the recombination equation.",
        ),
        Cue(
            "lean_program",
            "Lean 4: an executable checked model",
            28,
            (
                "Lean can also run the model. Hex to Base64 returns an optional "
                "string, so invalid input is explicit. Challenge one compares "
                "the computed value with the expected answer, and this equality "
                "is checked by the kernel. Main handles the optional result and "
                "prints it through IO. Running the Lean file produces the same "
                "string. The proof concerns this model; it does not certify "
                "Python or the dot net runtime."
            ),
            (
                "Reveal the model boundary, challenge1, checked equality and IO "
                "main; show the real Lean result."
            ),
        ),
        Cue(
            "outro",
            "Keep the bytes. Change the representation.",
            20,
            (
                "The whole solution is two transformations at the boundary. "
                "Inside, keep the raw bytes. Hex uses four bits per digit. Base64"
                " uses six bits per symbol. Every payload bit survives. The code,"
                " proof, and references are linked below. Next, we will use those"
                " bytes to build fixed XOR."
            ),
            "Return to the full verified result, then source links and next episode.",
        ),
    ),
)
