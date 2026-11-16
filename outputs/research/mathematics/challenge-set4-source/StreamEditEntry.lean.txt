import Solution4_25
import Solution4_26

/-! Finite list transformations for complete, chunked stream recovery.
Secrets appear only in the interpretation and correctness theorems. -/
namespace Cryptopals.StreamEditEntry
open Cryptopals.FixedXor Cryptopals.CTR

abbrev Window := Nat → Nat → Option (List Byte)
abbrev Editor := Nat → List Byte → Option (List Byte)

def zeroWindow (edit : Editor) (offset count : Nat) : Option (List Byte) :=
  (edit offset (List.replicate count 0)).map (fun answer => (answer.drop offset).take count)

def modelEdit (stream : Nat → Byte) (ciphertext : List Byte)
    (offset : Nat) (replacement : List Byte) : Option (List Byte) :=
  if offset + replacement.length ≤ ciphertext.length then
    some (ciphertext.take offset ++ applyStream stream offset replacement ++
      ciphertext.drop (offset + replacement.length))
  else none

theorem applyStream_take (stream : Nat → Byte) (offset count : Nat) (data : List Byte) :
    (applyStream stream offset data).take count = applyStream stream offset (data.take count) := by
  induction data generalizing offset count with
  | nil => simp [applyStream]
  | cons byte rest ih =>
    cases count with
    | zero => rfl
    | succ n => simpa [applyStream] using congrArg (List.cons (byte ^^^ stream offset)) (ih (offset + 1) n)

theorem applyStream_drop (stream : Nat → Byte) (offset count : Nat) (data : List Byte) :
    (applyStream stream offset data).drop count =
      applyStream stream (offset + count) (data.drop count) := by
  induction data generalizing offset count with
  | nil => simp [applyStream]
  | cons byte rest ih =>
    cases count with
    | zero => simp
    | succ n => simpa [applyStream, Nat.add_assoc, Nat.add_comm, Nat.add_left_comm] using ih (offset + 1) n

theorem zeroWindow_model (stream : Nat → Byte) (ciphertext : List Byte) (offset count : Nat)
    (inside : offset + count ≤ ciphertext.length) :
    zeroWindow (modelEdit stream ciphertext) offset count =
      some (applyStream stream offset (List.replicate count 0)) := by
  have off : offset ≤ ciphertext.length := by omega
  have pre : (ciphertext.take offset).length = offset := by simp [Nat.min_eq_left off]
  have len := CTREdit.zero_edit_same_length stream offset count
  simp only [zeroWindow, modelEdit, List.length_replicate, ite_eq_left inside, Option.map_some]
  congr 1
  rw [List.append_assoc, List.drop_append, pre, Nat.sub_self]
  simp only [List.drop_eq_nil_of_le (by omega : (ciphertext.take offset).length ≤ offset),
    List.nil_append, List.drop_zero]
  rw [List.take_append_of_le_length (by omega), List.take_of_length_le (by omega)]

def recoverFuel (oracle : Window) (cap : Nat) : Nat → Nat → List Byte → Option (List Byte)
  | 0, _, ciphertext => if ciphertext = [] then some [] else none
  | fuel + 1, offset, ciphertext =>
    if ciphertext = [] then some [] else if cap = 0 then none else
      let count := min cap ciphertext.length
      (oracle offset count).bind fun mask =>
        if mask.length = count then
          (recoverFuel oracle cap fuel (offset + count) (ciphertext.drop count)).map
            (fun tail => xorBytes (ciphertext.take count) mask ++ tail)
        else none

def recover (oracle : Window) (cap : Nat) (ciphertext : List Byte) : Option (List Byte) :=
  if cap = 0 then none else recoverFuel oracle cap ciphertext.length 0 ciphertext

def recoveryQueries (oracle : Window) (cap : Nat) : Nat → Nat → List Byte → Nat
  | 0, _, _ => 0
  | fuel + 1, offset, ciphertext =>
    if ciphertext = [] ∨ cap = 0 then 0 else
      let count := min cap ciphertext.length
      1 + match oracle offset count with
      | none => 0
      | some mask => if mask.length = count then
          recoveryQueries oracle cap fuel (offset + count) (ciphertext.drop count) else 0

theorem recovery_queries_bound (oracle : Window) (cap fuel offset : Nat) (ciphertext : List Byte) :
    recoveryQueries oracle cap fuel offset ciphertext ≤ fuel := by
  induction fuel generalizing offset ciphertext with
  | zero => simp [recoveryQueries]
  | succ fuel ih =>
    simp only [recoveryQueries]
    split
    · omega
    · split
      · omega
      · split
        · have bound := ih (offset + min cap ciphertext.length) (ciphertext.drop (min cap ciphertext.length))
          omega
        · omega

theorem recoverFuel_correct (oracle : Window) (stream : Nat → Byte) (cap bound fuel offset : Nat)
    (positive : 0 < cap)
    (honest : ∀ start count, start + count ≤ bound →
      oracle start count = some (applyStream stream start (List.replicate count 0)))
    (plaintext : List Byte) (enough : plaintext.length ≤ fuel) (inside : offset + plaintext.length ≤ bound) :
    recoverFuel oracle cap fuel offset (applyStream stream offset plaintext) = some plaintext := by
  induction fuel generalizing offset plaintext with
  | zero =>
    have empty : plaintext = [] := List.eq_nil_of_length_eq_zero (by omega)
    subst plaintext
    rfl
  | succ fuel ih =>
    by_cases empty : plaintext = []
    · subst plaintext; simp [recoverFuel, applyStream]
    · have nonempty : 0 < plaintext.length := List.length_pos_iff.mpr empty
      let count := min cap plaintext.length
      have count_le : count ≤ plaintext.length := Nat.min_le_right _ _
      have count_pos : 0 < count := Nat.lt_min.mpr ⟨positive, nonempty⟩
      have count_inside : offset + count ≤ bound := by omega
      have mask_len := CTREdit.zero_edit_same_length stream offset count
      have part_len : (plaintext.take count).length = count := by simp [Nat.min_eq_left count_le]
      have tail_enough : (plaintext.drop count).length ≤ fuel := by simp only [List.length_drop]; omega
      have tail_inside : offset + count + (plaintext.drop count).length ≤ bound := by
        simp only [List.length_drop]; omega
      have tail := ih (offset + count) (plaintext.drop count) tail_enough tail_inside
      have nonempty_cipher : applyStream stream offset plaintext ≠ [] := by
        intro eq; have := applyStream_length stream offset plaintext; rw [eq] at this; simp at this; omega
      simp only [recoverFuel, ite_eq_right nonempty_cipher, ite_eq_right (by omega : cap ≠ 0), applyStream_length]
      change (oracle offset count).bind _ = _
      rw [honest offset count count_inside]
      simp only [Option.bind_some, mask_len, applyStream_take, applyStream_drop]
      rw [tail]
      simp only [Option.map_some]
      have part := CTREdit.zero_edit_recovers stream offset (plaintext.take count)
      simp only [CTREdit.recover, part_len] at part
      rw [part, List.take_append_drop]
      exact ite_eq_left rfl

theorem complete_chunked_recovery (stream : Nat → Byte) (plaintext : List Byte) (cap : Nat)
    (positive : 0 < cap) :
    recover (zeroWindow (modelEdit stream (applyStream stream 0 plaintext))) cap
      (applyStream stream 0 plaintext) = some plaintext := by
  have honest : ∀ start count, start + count ≤ plaintext.length →
      zeroWindow (modelEdit stream (applyStream stream 0 plaintext)) start count =
        some (applyStream stream start (List.replicate count 0)) := by
    intro start count inside
    apply zeroWindow_model
    simpa only [applyStream_length] using inside
  simp only [recover, ite_eq_right (by omega : cap ≠ 0), applyStream_length]
  exact recoverFuel_correct _ _ _ plaintext.length _ 0 positive honest plaintext (Nat.le_refl _) (by omega)

theorem complete_recovery_queries (oracle : Window) (cap : Nat) (ciphertext : List Byte) :
    recoveryQueries oracle cap ciphertext.length 0 ciphertext ≤ ciphertext.length :=
  recovery_queries_bound _ _ _ _ _

def forgeWindow (ciphertext known desired : List Byte) : List Byte :=
  List.zipWith (fun c pair => CTRBitflip.forgeByte c pair.1 pair.2) ciphertext (known.zip desired)

theorem forgeWindow_correct (stream : Nat → Byte) (offset : Nat) (known desired : List Byte)
    (lengths : known.length = desired.length) :
    applyStream stream offset (forgeWindow (applyStream stream offset known) known desired) = desired := by
  induction known generalizing offset desired with
  | nil => cases desired <;> simp_all [forgeWindow, applyStream]
  | cons byte rest ih =>
    cases desired with
    | nil => simp at lengths
    | cons target targets =>
      simp only [List.length_cons, Nat.succ.injEq] at lengths
      simp only [forgeWindow, applyStream, List.zip_cons_cons, List.zipWith_cons_cons]
      rw [CTRBitflip.forged_byte_decrypts]
      exact congrArg (List.cons target) (ih (offset + 1) targets lengths)

theorem forgeWindow_length (ciphertext known desired : List Byte)
    (one : ciphertext.length = known.length) (two : known.length = desired.length) :
    (forgeWindow ciphertext known desired).length = known.length := by
  simp [forgeWindow, one, two]

theorem complete_same_position_change (stream : Nat → Byte) (left known desired right : List Byte)
    (lengths : known.length = desired.length) :
    applyStream stream 0
      (applyStream stream 0 left ++
       forgeWindow (applyStream stream left.length known) known desired ++
       applyStream stream (left.length + known.length) right) = left ++ desired ++ right := by
  have middleLen := forgeWindow_length (applyStream stream left.length known) known desired
    (applyStream_length _ _ _) lengths
  simp only [applyStream_append, applyStream_twice, applyStream_length, List.length_append,
    middleLen, Nat.zero_add]
  rw [forgeWindow_correct stream left.length known desired lengths]

end Cryptopals.StreamEditEntry
