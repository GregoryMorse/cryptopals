import Std
import Hex

/-! Pure 8-bit words and strict equal-length lists.
The kernel checks these model proofs. They do not verify Python, C# or their runtimes. -/
namespace Cryptopals.FixedXor

abbrev Byte := BitVec 8

-- video:byte-proof:start
theorem xor_twice (a mask : Byte) :
    (a ^^^ mask) ^^^ mask = a := by
  rw [BitVec.xor_assoc]
  simp
-- video:byte-proof:end

-- video:primitive:start
def xorBytes (left right : List Byte) :
    List Byte :=
  List.zipWith (fun a b => a ^^^ b) left right

def fixedXor (left right : List Byte) :
    Option (List Byte) :=
  if left.length = right.length
  then some (xorBytes left right)
  else none
-- video:primitive:end

theorem xorBytes_length (left right : List Byte)
    (h : left.length = right.length) :
    (xorBytes left right).length = left.length := by
  simp [xorBytes, List.length_zipWith, h]

theorem xorBytes_twice (left right : List Byte)
    (h : left.length = right.length) :
    xorBytes (xorBytes left right) right = left := by
  induction left generalizing right with
  | nil =>
    cases right <;> simp_all [xorBytes]
  | cons a tail ih =>
    cases right with
    | nil => simp at h
    | cons mask masks =>
      simp only [List.length_cons, Nat.succ.injEq] at h
      simp only [xorBytes, List.zipWith_cons_cons]
      rw [xor_twice]
      exact congrArg (List.cons a) (ih masks h)

-- video:list-proof:start
theorem fixedXor_twice (left right : List Byte)
    (h : left.length = right.length) :
    (fixedXor left right).bind
      (fun result => fixedXor result right) = some left := by
  simp [fixedXor, h, xorBytes_length left right h,
        xorBytes_twice left right h]
-- video:list-proof:end

theorem rejects_unequal_lengths (left right : List Byte)
    (h : left.length ≠ right.length) :
    fixedXor left right = none := by
  simp [fixedXor, h]

theorem xorBytes_comm (left right : List Byte) :
    xorBytes left right = xorBytes right left := by
  induction left generalizing right with
  | nil => cases right <;> rfl
  | cons a tail ih =>
    cases right with
    | nil => rfl
    | cons b rest =>
      simp only [xorBytes, List.zipWith_cons_cons]
      rw [BitVec.xor_comm]
      exact congrArg (List.cons (b ^^^ a)) (ih rest)

def decode (text : String) : Option (List Byte) :=
  (Cryptopals.decodeHex text.toList).map
    (List.map (fun n => BitVec.ofNat 8 n))

def digit (n : Nat) : Char := "0123456789abcdef".toList.getD n '?'

def encode (data : List Byte) : String :=
  String.ofList (data.flatMap fun b =>
    [digit (b.toNat / 16), digit (b.toNat % 16)])

-- video:conversion:start
def xorHex (left right : String) : Option String := do
  let a ← decode left
  let b ← decode right
  let result ← fixedXor a b
  pure (encode result)
-- video:conversion:end

-- video:program-input:start
def leftHex := "1c0111001f010100061a024b53535009181c"
def rightHex := "686974207468652062756c6c277320657965"
def expectedHex := "746865206b696420646f6e277420706c6179"
-- video:program-input:end

-- video:vector-proof:start
theorem challenge2_correct :
    xorHex leftHex rightHex = some expectedHex := by decide
-- video:vector-proof:end

example : xorHex "" "" = some "" := by decide
example : xorHex "00ff" "ff00" = some "ffff" := by decide
example : xorHex "00" "" = none := by decide
example : xorHex "0" "00" = none := by decide
example : xorHex "gg" "00" = none := by decide
example : xorHex "00 01" "00" = none := by decide

-- video:program-entry:start
def challenge2 : Bool :=
  xorHex leftHex rightHex == some expectedHex

def run : IO Unit := do
  unless challenge2 do
    throw (IO.userError "Challenge 2 failed")
  match xorHex leftHex rightHex with
  | some answer => IO.println answer
  | none => throw (IO.userError "Invalid input")
-- video:program-entry:end

-- These cover the guarded API, including its failure branch.
theorem fixedXor_comm (left right : List Byte) :
    fixedXor left right = fixedXor right left := by
  unfold fixedXor
  by_cases h : left.length = right.length
  · rw [ite_eq_left h, ite_eq_left h.symm]
    exact congrArg some (xorBytes_comm left right)
  · have h' : right.length ≠ left.length := Ne.symm h
    simp [h, h']

theorem fixedXor_length (left right result : List Byte)
    (h : fixedXor left right = some result) :
    result.length = left.length := by
  unfold fixedXor at h
  split at h
  next equal =>
    have result_eq : xorBytes left right = result := Option.some.inj h
    rw [← result_eq]
    exact xorBytes_length left right equal
  next unequal => contradiction

end Cryptopals.FixedXor
