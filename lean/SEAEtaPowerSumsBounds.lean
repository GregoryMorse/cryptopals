import SEAEtaPowerSumsLoop

set_option autoImplicit false

/-! Uniform bounds for the generated matrix. Integer row heights grow
linearly with the reached stage; modular raw heights and output heights
are independent of that stage. Every native read is derived in bounds. -/
namespace Cryptopals.SEAEtaPowerSumsBounds

open SEASeriesReductionWork SEASeriesPowerSchedule SEAEtaPowerSumsLoop

theorem scalar_height_mono (context : Context) (ell s before after : Nat) (order : before≤after) :
    SEAEtaWeightedBounds.scalarBits context ell s before≤SEAEtaWeightedBounds.scalarBits context ell s after :=
  height_mono_rounds context 1 _ _ _ (Nat.size_le_size (Nat.mul_le_mul_left s order))

theorem row_height_mono (context : Context) (ell s precision unitBits reciprocalBits before after : Nat) (order : before≤after) :
    rowBits context ell s precision unitBits reciprocalBits before≤rowBits context ell s precision unitBits reciprocalBits after := by
  have scalar := scalar_height_mono context ell s before after order
  have first := SEASeriesSequentialWork.bits_mono context (ell*precision) unitBits before after order
  have second := SEASeriesSequentialWork.bits_mono context precision reciprocalBits before after order
  cases mode : context.modulus with
  | none =>
      dsimp only [rowBits,outputBits,SEAEtaWeightedBounds.rawBits,firstBits,secondBits]
      rw [mode]
      dsimp only
      omega
  | some p => simp only [rowBits,outputBits,mode,le_refl]

theorem zero_bounds (ell precision : Nat) : Bounded (zeroRow ell precision) (ell+1).size := by
  intro value member
  simp only [zeroRow,List.mem_cons,List.mem_replicate] at member
  rcases member with rfl|⟨_,rfl⟩
  · simp only [Int.natAbs_natCast,le_refl]
  · simp

def matrixBits (context : Context) (ell s precision unitBits reciprocalBits stages : Nat) : Nat :=
  max (ell+1).size (rowBits context ell s precision unitBits reciprocalBits stages)

theorem every_row_bounds (context : Context) (unit reciprocal : List Int) (ell s v precision unitBits reciprocalBits stages : Nat)
    (hu : Bounded unit unitBits) (hr : Bounded reciprocal reciprocalBits) :
    ∀ values∈(run context unit reciprocal ell s v precision stages).rows,
      Bounded values (matrixBits context ell s precision unitBits reciprocalBits stages) := by
  rw [rows_state]
  intro values member
  simp only [rows,List.mem_cons,List.mem_map,List.mem_range] at member
  rcases member with rfl|⟨i,inside,rfl⟩
  · exact bounded_mono _ _ _ (zero_bounds ell precision) (Nat.le_max_left _ _)
  · exact bounded_mono _ _ _ (row_bounds context unit reciprocal ell s v precision unitBits reciprocalBits (i+1) hu hr)
      ((row_height_mono context ell s precision unitBits reciprocalBits (i+1) stages (by omega)).trans (Nat.le_max_right _ _))

theorem ordinary_read (context : Context) (unit reciprocal : List Int) (ell s v precision stage n : Nat)
    (he : 0<ell) (hp : 0<precision) (inside : n<precision) :
    SEAEtaWeightedBounds.source ell v stage n<(run context unit reciprocal ell s v precision stage).first.length := by
  rw [first_length context unit reciprocal ell s v precision stage he hp]
  exact SEAEtaWeightedBounds.ordinary_read_inside ell v stage precision n he inside

theorem exceptional_read (context : Context) (unit reciprocal : List Int) (ell s v precision stage n : Nat)
    (hp : 0<precision) (inside : n<precision) :
    SEAEtaWeightedBounds.tailIndex ell v stage n<(run context unit reciprocal ell s v precision stage).second.length := by
  rw [second_length context unit reciprocal ell s v precision stage hp]
  exact SEAEtaWeightedBounds.exceptional_read_inside ell v stage precision n inside

theorem modular_raw_height (context : Context) (ell s precision unitBits reciprocalBits stage p : Nat)
    (mode : context.modulus=some p) :
    SEAEtaWeightedBounds.rawBits context ell s stage (firstBits context ell precision unitBits stage)
      (secondBits context precision reciprocalBits stage)=seedHeight context ell.size+seedHeight context 1+1 := by
  have field : p.size≤seedHeight context ell.size := by
    simpa only [modulusBits,mode,Option.map_some,Option.getD_some] using (seed_bounds context ell.size).2.2
  have seed := (seed_bounds context ell.size).1
  simp only [SEAEtaWeightedBounds.rawBits,SEAEtaWeightedBounds.scalarBits,firstBits,secondBits,
    SEASeriesSequentialWork.bits,mode,modular_height context 1 _ _ p mode field]
  omega

theorem modular_row_height (context : Context) (ell s precision unitBits reciprocalBits stage p : Nat)
    (mode : context.modulus=some p) : rowBits context ell s precision unitBits reciprocalBits stage=p.size := by
  simp only [rowBits,outputBits,mode]

def integerSlope (context : Context) (ell s precision unitBits reciprocalBits : Nat) : Nat :=
  ell.size+unitBits+(ell*precision).size+reciprocalBits+precision.size+2*s*(seedHeight context ell.size+1)+3

theorem integer_raw_linear (context : Context) (ell s precision unitBits reciprocalBits stage : Nat)
    (mode : context.modulus=none) (hs : 0<s) (hi : 0<stage) :
    SEAEtaWeightedBounds.rawBits context ell s stage (firstBits context ell precision unitBits stage)
      (secondBits context precision reciprocalBits stage)≤stage*integerSlope context ell s precision unitBits reciprocalBits := by
  let a := unitBits+(ell*precision).size
  let b := reciprocalBits+precision.size
  let c := 2*s*(seedHeight context ell.size+1)
  have scalar := integer_height_linear context 1 (seedHeight context ell.size) (s*stage)
    (seed_bounds context ell.size).2.2 (Nat.mul_pos hs hi)
  have sc : SEAEtaWeightedBounds.scalarBits context ell s stage≤stage*c := by
    dsimp only [SEAEtaWeightedBounds.scalarBits,c]
    simpa only [Nat.size_one,Nat.mul_assoc,Nat.mul_comm,Nat.mul_left_comm] using scalar
  have constant : ell.size+2≤stage*(ell.size+2) := Nat.le_mul_of_pos_left _ hi
  have two : 2≤stage*2 := Nat.le_mul_of_pos_left _ hi
  have first := Nat.mul_le_mul_left stage (show ell.size+2+a≤ integerSlope context ell s precision unitBits reciprocalBits by dsimp only [integerSlope,a]; omega)
  have second := Nat.mul_le_mul_left stage (show 2+b+c≤ integerSlope context ell s precision unitBits reciprocalBits by dsimp only [integerSlope,b,c]; omega)
  have fa : ell.size+(1+stage*a)+1≤stage*integerSlope context ell s precision unitBits reciprocalBits := by
    rw [Nat.mul_add] at first
    omega
  have fb : SEAEtaWeightedBounds.scalarBits context ell s stage+(1+stage*b)+1≤stage*integerSlope context ell s precision unitBits reciprocalBits := by
    simp only [Nat.mul_add] at second
    omega
  simp only [SEAEtaWeightedBounds.rawBits,firstBits,secondBits,SEASeriesSequentialWork.bits,mode]
  change max (ell.size+(1+stage*a)) (SEAEtaWeightedBounds.scalarBits context ell s stage+(1+stage*b))+1≤_
  omega

theorem integer_row_linear (context : Context) (ell s precision unitBits reciprocalBits stage : Nat)
    (mode : context.modulus=none) (hs : 0<s) (hi : 0<stage) :
    rowBits context ell s precision unitBits reciprocalBits stage≤stage*integerSlope context ell s precision unitBits reciprocalBits := by
  simpa only [rowBits,outputBits,mode] using integer_raw_linear context ell s precision unitBits reciprocalBits stage mode hs hi

end Cryptopals.SEAEtaPowerSumsBounds
