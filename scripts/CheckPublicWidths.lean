import CheckReturnCoverage

/-! Numeric boundaries for the host correspondence review. These are
    integer and byte theorems, independent of either language runtime. -/

set_option autoImplicit false

namespace Cryptopals.PublicWidths

open IntegerBoundary FixedXor RSAEntry SRP CoprimePrefix LiveBank LiveTrace
open PaddingSourceController PaddingPublicIntervalReadout47 PaddingFastSourceChoice47
open PaddingOracleSourceTrace IntervalArithmetic

variable {n b d v bits len x p q k quota budget : ℕ}

def bytes (n : ℕ) := (n.size+7)/8

theorem size_exact (width : 0 < bits) :
    n.size = bits ↔ 2^(bits-1) ≤ n ∧ n < 2^bits := by
  have above := Nat.size_le (m := n) (n := bits)
  have below := Nat.size_le (m := n) (n := bits-1)
  omega

theorem width_exact (pos : 0 < len) :
    bytes n = len ↔ 256^(len-1) ≤ n ∧ n < 256^len := by
  rw [radix,radix]
  unfold bytes
  have above := Nat.size_le (m := n) (n := 8*len)
  have below := Nat.size_le (m := n) (n := 8*(len-1))
  omega

theorem encoded_word (h : Size n b d v bits len) (arg : x < n) :
    (fixedBytes len x).length = len ∧ decodeInteger (fixedBytes len x) = x ∧
    ∀ xs : List Byte, xs.length = len → decodeInteger xs = x → xs = fixedBytes len x := by
  have cap : n < 256^len := by rw [radix,← h.bytes]; exact h.high
  have back := encode_decode (arg.trans cap)
  refine ⟨fixed_bytes_length _ _,back,?_⟩
  intro xs length eq
  exact code_inj (length.trans (fixed_bytes_length _ _).symm) (eq.trans back.symm)

theorem initial_population (h : Size n b d v bits len) (u : ℕ) :
    intervalTotal (initialState b u).intervals = b ∧ 2^31 ≤ b := by
  have high := h.shape.large
  simp [intervalTotal,intervalCard,initialState]
  omega

theorem entry_limit (hp : p.Prime) (hq : q.Prime)
    (large : 2^255 ≤ p*q) (limit : quota ≤ 2000000)
    {accept : ℕ → Bool} (first : First (p*q) quota accept k) :
    k+2 ≤ 4000002 ∧ used (p*q) k ≤ 2000000 := by
  have count : k ≤ 2*quota := by
    rcases le_total p q with order|order
    · exact inspections_le hp hq (beyond order large limit) first
    · rw [Nat.mul_comm p q] at first large
      exact inspections_le hq hp (beyond order large limit) first
  exact ⟨by omega,(used_le first).trans limit⟩

variable {st : State} {seq : List Step} {f : ℤ → Bool}
variable {a j m A J M : ℕ}

/-- The final unsuccessful selection is included in A, J and M.
    Counts already accumulated on entry need not be zero. -/
theorem counters (track : Timeline f n b d v st budget seq a j m A J M) :
    A ≤ a+budget+1 ∧ J ≤ j+budget ∧ M ≤ m+budget*(d+1) := by
  induction track with
  | done => omega
  | @last st k w z a j m _ _ proof _ =>
    have calls := (choose_spec f n b st (k+1)).1
    have windows := proof.2.2.2.1
    have ranges := proof.2.2.2.2.1.trans (Nat.mul_le_mul_right (d+1) calls)
    omega
  | @next st tail k w z a j m A J M t _ _ proof hit _ _ ih =>
    let used := (choose f n b st (k+1)).calls
    have calls : used ≤ k+1 := (choose_spec f n b st (k+1)).1
    have pos : 0 < used := ((choose_spec f n b st (k+1)).2.2.2 t hit).2.2
    have windows : w ≤ used := proof.2.2.2.1
    have ranges : (compactChoose f n b st (k+1)).rangeCounts ≤ used*(d+1) :=
      proof.2.2.2.2.1
    have split : (k+1-used)*(d+1) + used*(d+1) = (k+1)*(d+1) := by
      rw [← Nat.add_mul,Nat.sub_add_cancel calls]
    dsimp only [used] at calls pos windows ranges split
    omega

theorem operational_limits (depth : d ≤ 754) (cap : budget ≤ 2000000)
    (track : Timeline f n b d v st budget seq 0 0 0 A J M) :
    A ≤ 2000001 ∧ J ≤ 2000000 ∧ M ≤ 1510000000 := by
  obtain ⟨attempts,windows,ranges⟩ := counters track
  have bound := Nat.mul_le_mul cap (show d+1 ≤ 755 by omega)
  omega

theorem signed32 (small : x < 2^31) :
    (BitVec.ofNat 32 x).toInt = (x : ℤ) := by
  rw [BitVec.toInt_eq_toNat_cond,BitVec.toNat_ofNat,Nat.mod_eq_of_lt (by omega)]
  exact ite_eq_left (by omega)

theorem signed_counts (depth : d ≤ 754) (cap : budget ≤ 2000000)
    (track : Timeline f n b d v st budget seq 0 0 0 A J M) :
    ∀ x ≤ max A (max J M), (BitVec.ofNat 32 x).toInt = (x : ℤ) := by
  have limits := operational_limits depth cap track
  intro x hx
  exact signed32 (by omega)

/-- A full-width unsigned word has its high bit set. An equally
    long encoding with a lower leading byte does not imply full width. -/
theorem full_width (h : Size n b d v bits len) (lower : 2^(bits-1) ≤ n) :
    n.size = bits ∧ bytes n = len ∧ (BitVec.ofNat bits n).toInt < 0 ∧
    256^(len-1) ≤ n ∧ n < 256^len := by
  have high := h.high
  have size := (size_exact h.positive).mpr ⟨lower,high⟩
  have eq := h.bytes
  have pos := h.positive
  have width : bytes n = len := by unfold bytes; omega
  refine ⟨size,width,?_,(width_exact (by omega)).mp width⟩
  have upper : 2^bits = 2^(bits-1)*2 := by rw [← pow_succ,Nat.sub_add_cancel pos]
  rw [BitVec.toInt_eq_toNat_cond,BitVec.toNat_ofNat,Nat.mod_eq_of_lt high]
  split <;> omega

theorem byte_count_insufficient (len : ℕ) (pos : 0 < len) :
    bytes (256^(len-1)) = len ∧ (256^(len-1) : ℕ).size < 8*len := by
  have low := Nat.pow_lt_pow_right (by decide : 1 < 256)
    (show len-1 < len by omega)
  have size : (256^(len-1) : ℕ).size ≤ 8*len-1 := by
    apply Nat.size_le.mpr
    rw [radix]
    exact Nat.pow_lt_pow_right (by decide) (by omega)
  exact ⟨(width_exact pos).mpr ⟨le_rfl,low⟩,by omega⟩

theorem width256 (size : 2^255 ≤ n ∧ n < 2^256) :
    n.size = 256 ∧ bytes n = 32 ∧ (BitVec.ofNat 256 n).toInt < 0 ∧
    256^31 ≤ n ∧ n < 256^32 :=
  full_width (size256 size) size.1

set_option exponentiation.threshold 800 in
theorem width768 (size : 2^767 ≤ n ∧ n < 2^768) :
    n.size = 768 ∧ bytes n = 96 ∧ (BitVec.ofNat 768 n).toInt < 0 ∧
    256^95 ≤ n ∧ n < 256^96 :=
  full_width (size768 size) size.1

/-- Both running and final counters on the actual route fit the
    signed representation. This excludes the interval population
    and the arithmetic bill, which are separate mathematical quantities. -/
theorem actual_counts {e x a y initial : ℕ} (depth : d ≤ 754) (cap : budget ≤ 2000000)
    (route : ReturnBridge.Run f n b d v bits len e x a y quota initial budget) :
    ∃ steps A J M, Route f n e y b initial budget d v steps ∧
      Timeline f n b d v (initialState b initial) budget steps 0 0 0 A J M ∧
      A ≤ 2000001 ∧ J ≤ 2000000 ∧ M ≤ 2000000*(d+1) ∧
      (∀ value ≤ max A (max J M), (BitVec.ofNat 32 value).toInt = (value : ℤ)) ∧
      ∀ now tail, At (initialState b initial) steps now tail →
        ∃ k i s t, Timeline f n b d v now k tail i s t A J M ∧
          ∀ value ≤ max i (max s t), (BitVec.ofNat 32 value).toInt = (value : ℤ) := by
  obtain ⟨steps,trace,A,J,M,path,positions⟩ := route
  obtain ⟨attempts,windows,_⟩ := operational_limits depth cap path
  have work := (counters path).2.2
  rw [Nat.zero_add] at work
  have cast := signed_counts depth cap path
  refine ⟨steps,A,J,M,trace,path,attempts,windows,
    work.trans (Nat.mul_le_mul_right _ cap),cast,?_⟩
  intro now tail atNow
  obtain ⟨_,k,i,s,t,_,rest,_⟩ := positions now tail atNow
  have le := LiveTrace.monotone rest
  refine ⟨k,i,s,t,rest,?_⟩
  intro value bound
  exact cast value (by omega)

theorem counter_ceiling_256 : 2000000*(242+1) = 486000000 := by decide
theorem counter_ceiling_768 : 2000000*(754+1) = 1510000000 := by decide

#print axioms size_exact
#print axioms width_exact
#print axioms encoded_word
#print axioms initial_population
#print axioms entry_limit
#print axioms counters
#print axioms operational_limits
#print axioms signed32
#print axioms signed_counts
#print axioms full_width
#print axioms byte_count_insufficient
#print axioms width256
#print axioms width768
#print axioms actual_counts
#print axioms counter_ceiling_256
#print axioms counter_ceiling_768

end Cryptopals.PublicWidths
