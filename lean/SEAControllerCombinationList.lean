import SEAControllerFallback
import SchoofTraceCRT

set_option autoImplicit false

/-! The nested list comprehension in both SEA `_combinations`/`Combinations`
functions.  Each accepted candidate extends every previous CRT value. -/
namespace Cryptopals.SEAControllerCombinationList

open SEAControllerFallback SchoofTraceCRT

def extend (modulus ell inverse : Int) (values candidates : List Int) :
    List Int :=
  values.flatMap fun value =>
    candidates.map fun residue => crtStep value modulus ell residue inverse

def combinations (inverse : Int → Int → Int) :
    List Observation → Int → List Int → Int × List Int
  | [], modulus, values => (modulus, values)
  | o :: rest, modulus, values =>
      combinations inverse rest (modulus * o.ell)
        (extend modulus o.ell (inverse modulus o.ell)
          values o.candidates)

def ValidGroup (actual : Int) (inverse : Int → Int → Int) :
    List Observation → Int → Prop
  | [], _ => True
  | o :: rest, modulus =>
      0 < o.ell ∧
      modulus.natAbs.Coprime o.ell.natAbs ∧
      Retains actual o ∧
      modulus * inverse modulus o.ell ≡ 1 [ZMOD o.ell] ∧
      ValidGroup actual inverse rest (modulus * o.ell)

theorem extend_contains (modulus ell inverse : Int)
    (values candidates : List Int) (value residue : Int)
    (valueMember : value ∈ values) (residueMember : residue ∈ candidates) :
    crtStep value modulus ell residue inverse ∈
      extend modulus ell inverse values candidates := by
  simp only [extend, List.mem_flatMap, List.mem_map]
  exact ⟨value, valueMember, residue, residueMember, rfl⟩

/-- The list construction preserves a representative of the actual trace
at every iteration.  It does not discard the true branch when other
candidates are present. -/
theorem combinations_contain_actual (actual : Int)
    (inverse : Int → Int → Int)
    (observations : List Observation) (modulus : Int) (values : List Int)
    (valid : ValidGroup actual inverse observations modulus)
    (start : ∃ value ∈ values, actual % modulus = value) :
    ∃ value ∈ (combinations inverse observations modulus values).2,
      actual % (combinations inverse observations modulus values).1 = value := by
  induction observations generalizing modulus values with
  | nil => simpa [combinations] using start
  | cons o rest ih =>
      rcases valid with ⟨_, coprime, retained, inverseCorrect, restValid⟩
      obtain ⟨value, valueMember, valueCorrect⟩ := start
      obtain ⟨residue, residueMember, residueCorrect⟩ :=
        List.mem_map.mp retained.2
      have newCorrect : actual % o.ell = residue % o.ell := by
        simpa only using residueCorrect.symm
      have oldCorrect : actual % modulus = value % modulus := by
        rw [valueCorrect, ← valueCorrect, Int.emod_emod]
      have stepCorrect : actual % (modulus * o.ell) =
          crtStep value modulus o.ell residue (inverse modulus o.ell) :=
        crtStep_preserves_actual_trace actual value modulus o.ell residue
          (inverse modulus o.ell) coprime oldCorrect newCorrect inverseCorrect
      have next : ∃ candidate ∈
          extend modulus o.ell (inverse modulus o.ell) values o.candidates,
          actual % (modulus * o.ell) = candidate :=
        ⟨_, extend_contains modulus o.ell (inverse modulus o.ell)
          values o.candidates value residue valueMember residueMember,
          stepCorrect⟩
      exact ih _ _ restValid next

theorem source_combinations_contain_actual (actual : Int)
    (inverse : Int → Int → Int) (observations : List Observation)
    (valid : ValidGroup actual inverse observations 1) :
    ∃ value ∈ (combinations inverse observations 1 [0]).2,
      actual % (combinations inverse observations 1 [0]).1 = value := by
  apply combinations_contain_actual actual inverse observations 1 [0] valid
  exact ⟨0, by simp, by norm_num⟩

end Cryptopals.SEAControllerCombinationList
