import GCM65WordBasis

/-! Source-shaped OR packing of a Boolean dependency row into a Python int
or C# BigInteger. The row's bit at position `j` is exactly its `j`th Boolean
matrix entry; the separate parity lemma for the hosts' popcount-based dot
function is still required. -/
namespace Cryptopals.GCMLengthExtension

private def appendPackedBit {n : Nat} (entries : Fin n → Bool)
    (packed : Nat) (i : Fin n) : Nat :=
  if entries i then packed ||| (1 <<< i.val) else packed

private theorem appendPackedBit_testBit {n : Nat}
    (entries : Fin n → Bool) (packed : Nat) (i j : Fin n) :
    (appendPackedBit entries packed i).testBit j.val =
      (packed.testBit j.val || (entries i && decide (i.val = j.val))) := by
  cases selected : entries i with
  | false => simp [appendPackedBit, selected]
  | true =>
      simp only [appendPackedBit, selected, ite_true, Nat.testBit_or,
        Nat.shiftLeft_eq, one_mul, Nat.testBit_two_pow, Bool.true_and]

private theorem foldPacked_testBit {n : Nat}
    (entries : Fin n → Bool) (items : List (Fin n))
    (packed : Nat) (j : Fin n) :
    (items.foldl (appendPackedBit entries) packed).testBit j.val =
      (packed.testBit j.val ||
        items.any (fun i => entries i && decide (i.val = j.val))) := by
  induction items generalizing packed with
  | nil => simp
  | cons head tail ih =>
      simp only [List.foldl_cons, List.any_cons, ih,
        appendPackedBit_testBit]
      ac_rfl

def packBooleanRow {n : Nat} (entries : Fin n → Bool) : Nat :=
  (List.finRange n).foldl (appendPackedBit entries) 0

theorem packBooleanRow_false (n : Nat) :
    packBooleanRow (fun _ : Fin n => false) = 0 := by
  have foldZero (items : List (Fin n)) :
      items.foldl (appendPackedBit (fun _ : Fin n => false)) 0 = 0 := by
    induction items with
    | nil => rfl
    | cons head tail ih =>
        simpa [appendPackedBit] using ih
  exact foldZero (List.finRange n)

theorem packBooleanRow_lt_two_pow {n : Nat} (entries : Fin n → Bool) :
    packBooleanRow entries < 2 ^ n := by
  have foldBound (items : List (Fin n)) (packed : Nat)
      (bounded : packed < 2 ^ n) :
      items.foldl (appendPackedBit entries) packed < 2 ^ n := by
    induction items generalizing packed with
    | nil => exact bounded
    | cons position rest ih =>
        apply ih
        by_cases selected : entries position
        · simp only [appendPackedBit, selected, ite_true]
          apply Nat.or_lt_two_pow bounded
          rw [Nat.shiftLeft_eq, one_mul]
          exact Nat.pow_lt_pow_right (by decide) position.isLt
        · simpa [appendPackedBit, selected] using bounded
  exact foldBound (List.finRange n) 0 (by positivity)

theorem packBooleanRow_testBit {n : Nat}
    (entries : Fin n → Bool) (j : Fin n) :
    (packBooleanRow entries).testBit j.val = entries j := by
  rw [packBooleanRow, foldPacked_testBit]
  apply Bool.eq_iff_iff.mpr
  simp only [Nat.zero_testBit, Bool.false_or]
  simp only [List.any_eq_true, Bool.and_eq_true,
    decide_eq_true_eq, List.mem_finRange]
  constructor
  · rintro ⟨i, _, selected, equal⟩
    have same : i = j := Fin.ext equal
    simpa [same] using selected
  · intro selected
    exact ⟨j, trivial, selected, rfl⟩

def variableIndex (power : Fin 17) (bit : Fin 128) : Fin 2176 :=
  ⟨power.val * 128 + bit.val, by omega⟩

def variablePower (index : Fin 2176) : Fin 17 :=
  ⟨index.val / 128, by omega⟩

def variableBit (index : Fin 2176) : Fin 128 :=
  ⟨index.val % 128, Nat.mod_lt _ (by decide)⟩

theorem variablePower_index (power : Fin 17) (bit : Fin 128) :
    variablePower (variableIndex power bit) = power := by
  apply Fin.ext
  simp only [variablePower, variableIndex]
  omega

theorem variableBit_index (power : Fin 17) (bit : Fin 128) :
    variableBit (variableIndex power bit) = bit := by
  apply Fin.ext
  simp only [variableBit, variableIndex]
  omega

theorem variableIndex_components (index : Fin 2176) :
    variableIndex (variablePower index) (variableBit index) = index := by
  apply Fin.ext
  simp only [variableIndex, variablePower, variableBit]
  omega

def dependencyEntry (outputBit : Fin 17) (inputBit : Fin 128)
    (columnIndex : Fin 2176) : Bool :=
  (wordColumn (variablePower columnIndex)
    (inputBitWord (variableBit columnIndex))
    (inputBitWord inputBit)).getLsbD outputBit.val

def packedDependencyRow (outputBit : Fin 17)
    (inputBit : Fin 128) : Nat :=
  packBooleanRow (dependencyEntry outputBit inputBit)

theorem packedDependencyRow_testBit
    (outputBit : Fin 17) (inputBit : Fin 128)
    (power : Fin 17) (deltaBit : Fin 128) :
    (packedDependencyRow outputBit inputBit).testBit
      (variableIndex power deltaBit).val =
      (wordColumn power (inputBitWord deltaBit)
        (inputBitWord inputBit)).getLsbD outputBit.val := by
  rw [packedDependencyRow, packBooleanRow_testBit]
  simp only [dependencyEntry, variablePower_index, variableBit_index]

theorem packedDependencyRow_all_columns
    (outputBit : Fin 17) (inputBit : Fin 128)
    (columnIndex : Fin 2176) :
    (packedDependencyRow outputBit inputBit).testBit columnIndex.val =
      dependencyEntry outputBit inputBit columnIndex :=
  packBooleanRow_testBit (dependencyEntry outputBit inputBit) columnIndex

/-- Challenge 64 observes all 32 low tag bits, while Challenge 65's square
affine system uses only the first seventeen. Both use the same host column
packing order. -/
def dependencyEntry32 (outputBit : Fin 32) (inputBit : Fin 128)
    (columnIndex : Fin 2176) : Bool :=
  (wordColumn (variablePower columnIndex)
    (inputBitWord (variableBit columnIndex))
    (inputBitWord inputBit)).getLsbD outputBit.val

def packedDependencyRow32 (outputBit : Fin 32)
    (inputBit : Fin 128) : Nat :=
  packBooleanRow (dependencyEntry32 outputBit inputBit)

theorem packedDependencyRow32_testBit
    (outputBit : Fin 32) (inputBit : Fin 128)
    (power : Fin 17) (deltaBit : Fin 128) :
    (packedDependencyRow32 outputBit inputBit).testBit
      (variableIndex power deltaBit).val =
      (wordColumn power (inputBitWord deltaBit)
        (inputBitWord inputBit)).getLsbD outputBit.val := by
  rw [packedDependencyRow32, packBooleanRow_testBit]
  simp only [dependencyEntry32, variablePower_index, variableBit_index]

theorem packedDependencyRow32_all_columns
    (outputBit : Fin 32) (inputBit : Fin 128)
    (columnIndex : Fin 2176) :
    (packedDependencyRow32 outputBit inputBit).testBit columnIndex.val =
      dependencyEntry32 outputBit inputBit columnIndex :=
  packBooleanRow_testBit (dependencyEntry32 outputBit inputBit) columnIndex

end Cryptopals.GCMLengthExtension
