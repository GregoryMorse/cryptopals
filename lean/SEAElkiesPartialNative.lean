import SEAElkiesPartialInputs

set_option autoImplicit false

/-! Native index interpretation of the unbounded-integer partial model.
All actual increments and exponent/falling-factor subtractions fit the
original signed-word bound. BigInteger coefficients need no word bound. -/
namespace Cryptopals.SEAElkiesPartialNative

open SEAElkiesPartialStream SEAElkiesPartialLayout
open SEASeriesReductionWork SEAEtaNewtonLayout SEAEtaNewtonCoreResults
open SEAEtaEntryChecks SEAEtaEntryData

def Domain (limit dx dy : Nat) (input : List (List Int)) : Prop :=
  input.length ≤ limit ∧ (∀ row∈input,row.length ≤ limit) ∧ dx ≤ limit ∧ dy ≤ limit

theorem row_cursor (limit dx dy i : Nat) (input : List (List Int))
    (domain : Domain limit dx dy input) (visited : i < input.length) :
    i ≤ limit ∧ i+1 ≤ limit := by have := domain.1; omega

theorem column_cursor (limit dx dy j : Nat) (input : List (List Int)) (row : List Int)
    (domain : Domain limit dx dy input) (member : row∈input) (visited : j < row.length) :
    j ≤ limit ∧ j+1 ≤ limit := by have := domain.2.1 row member; omega

theorem selected_parameters (limit : Nat) (config : SEAElkiesPartialStream.Config) (input : List (List Int)) (cell : Cell)
    (domain : Domain limit config.dx config.dy input) (member : cell∈cells 0 input)
    (selected : Selected config cell) :
    cell.i+1 ≤ limit ∧ cell.j+1 ≤ limit ∧ cell.i-config.dx ≤ limit ∧ cell.j-config.dy ≤ limit ∧
      ((cell.i-config.dx : Nat) : Int)=(cell.i : Int)-config.dx ∧
      ((cell.j-config.dy : Nat) : Int)=(cell.j : Int)-config.dy := by
  have entry := cells_member 0 input cell member
  obtain ⟨row,rowMember,column,_⟩ := entry.2.2
  have rowBound := domain.1
  have columnBound := domain.2.1 row rowMember
  have exponents := SEAElkiesMonomialWork.source_exponents cell.i cell.j config.dx config.dy selected.1 selected.2.1
  exact ⟨by omega,by omega,by omega,by omega,exponents.1,exponents.2⟩

theorem falling_cursor (index order k limit : Nat) (represented : index ≤ limit)
    (selected : order ≤ index) (visited : k < order) :
    k+1 ≤ limit ∧ 0 < index-k ∧ index-k ≤ limit ∧ ((index-k : Nat) : Int)=(index : Int)-k := by
  exact ⟨by omega,by omega,by omega,Int.natCast_sub (by omega)⟩

theorem terminal_cursors (limit dx dy : Nat) (input : List (List Int))
    (domain : Domain limit dx dy input) :
    max input.length dx ≤ limit ∧ ∀ row∈input,max row.length dy ≤ limit := by
  refine ⟨max_le domain.1 domain.2.2.1,?_⟩
  intro row member
  exact max_le (domain.2.1 row member) domain.2.2.2

theorem generated_domain (context : Context) (route : Route) (ell verification limit dx dy : Nat)
    [NeZero ell] [Fact (Nat.Prime ell)] (admissible : Admissible context ell) (three : 3 ≤ ell)
    (room : 288 ≤ limit) (allocated : SEAEtaParameterBounds.expanded ell verification ≤ limit)
    (hx : dx ≤ limit) (hy : dy ≤ limit) :
    Domain limit dx dy (SEAEtaNormalizedCore.normalized context route ell verification) := by
  have ranges := SEAEtaEntryDomains.native_parameters ell verification limit three room allocated
  have rows := SEAElkiesPartialInputs.normalized_rows context route ell verification admissible
  have width := SEAElkiesPartialInputs.normalized_bounds context route ell verification admissible
  refine ⟨by rw [rows]; exact ranges.2.2.2.2.1,?_,hx,hy⟩
  intro row member
  have bound := (width row member).1
  have precision := ranges.2.2.1
  have equation : SEAEtaParameterBounds.precision ell verification=SEAEtaParameters.sourceV ell+2+verification := rfl
  change row.length ≤ SEAEtaParameters.sourceV ell+1 at bound
  omega

theorem returned_domain (generatorCsharp : Bool) (limit : Nat) (input : Input) (relation : SEAEtaGeneratorWork.Relation)
    (native : SEAEtaEntryDomains.NativeDomain limit input)
    (returned : (SEAEtaGeneratorWork.compute generatorCsharp input).relation=some relation)
    (dx dy : Nat) (hx : dx ≤ limit) (hy : dy ≤ limit) : Domain limit dx dy relation.coefficients := by
  obtain ⟨valid,units,equal⟩ := SEAEtaGeneratorResults.returned_view generatorCsharp input relation returned
  let ready := data generatorCsharp input valid
  have entered := SEAEtaGeneratorResults.ready_returned generatorCsharp input valid
  have domain := SEAEtaEntryData.returned_domain generatorCsharp input ready entered
  have : NeZero ready.ell := ⟨by have := domain.1; omega⟩
  have : Fact (Nat.Prime ready.ell) := ⟨domain.2.1⟩
  have admissible := (SEAEtaGeneratorResults.ready_units generatorCsharp input ready entered).mpr units
  have allocation := SEAEtaEntryDomains.returned_allocation generatorCsharp limit input ready native entered
  rw [equal]
  exact generated_domain ready.context ready.route ready.ell ready.verification limit dx dy
    admissible allocation.1 allocation.2.1 allocation.2.2 hx hy

end Cryptopals.SEAElkiesPartialNative
