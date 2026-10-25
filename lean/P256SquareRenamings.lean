import WordRegisterRenaming

set_option autoImplicit false

/-! Complete register permutations generated from the two literal square layouts.
All unspecified physical registers are paired bijectively; virtual word slots
remain fixed. The maps are equivalences built only from checked transpositions. -/
namespace Cryptopals.P256SquareRenamings

def doubleMap : Equiv.Perm Nat := ((((((((Equiv.refl Nat).trans (Equiv.swap 3 5)).trans (Equiv.swap 3 7)).trans (Equiv.swap 3 10)).trans (Equiv.swap 3 8)).trans (Equiv.swap 3 12)).trans (Equiv.swap 4 6)).trans (Equiv.swap 9 13)).trans (Equiv.swap 9 11)

set_option maxRecDepth 4096 in
theorem doubleMap_images : (List.range 15).map doubleMap = [0, 1, 2, 5, 6, 7, 4, 10, 12, 13, 8, 9, 3, 11, 14] := by rfl

def publicFold : Equiv.Perm Nat := (((((((((((Equiv.refl Nat).trans (Equiv.swap 2 4)).trans (Equiv.swap 2 6)).trans (Equiv.swap 2 8)).trans (Equiv.swap 2 3)).trans (Equiv.swap 2 5)).trans (Equiv.swap 2 7)).trans (Equiv.swap 2 9)).trans (Equiv.swap 2 13)).trans (Equiv.swap 2 14)).trans (Equiv.swap 2 11)).trans (Equiv.swap 2 10)

set_option maxRecDepth 4096 in
theorem publicFold_images : (List.range 15).map publicFold = [0, 1, 4, 5, 6, 7, 8, 9, 3, 13, 2, 10, 12, 14, 11] := by rfl

def internalAdd : Equiv.Perm Nat := ((((Equiv.refl Nat).trans (Equiv.swap 6 10)).trans (Equiv.swap 7 11)).trans (Equiv.swap 8 12)).trans (Equiv.swap 9 13)

set_option maxRecDepth 4096 in
theorem internalAdd_images : (List.range 15).map internalAdd = [0, 1, 2, 3, 4, 5, 10, 11, 12, 13, 6, 7, 8, 9, 14] := by rfl

def internalSelect : Equiv.Perm Nat := ((((Equiv.refl Nat).trans (Equiv.swap 2 10)).trans (Equiv.swap 3 11)).trans (Equiv.swap 4 12)).trans (Equiv.swap 5 13)

set_option maxRecDepth 4096 in
theorem internalSelect_images : (List.range 15).map internalSelect = [0, 1, 10, 11, 12, 13, 6, 7, 8, 9, 2, 3, 4, 5, 14] := by rfl

def publicAdd : Equiv.Perm Nat := ((((((((((Equiv.refl Nat).trans (Equiv.swap 2 8)).trans (Equiv.swap 2 6)).trans (Equiv.swap 2 4)).trans (Equiv.swap 2 3)).trans (Equiv.swap 2 9)).trans (Equiv.swap 2 7)).trans (Equiv.swap 2 5)).trans (Equiv.swap 2 13)).trans (Equiv.swap 2 14)).trans (Equiv.swap 2 10)

set_option maxRecDepth 4096 in
theorem publicAdd_images : (List.range 15).map publicAdd = [0, 1, 8, 9, 3, 13, 4, 5, 6, 7, 2, 11, 12, 14, 10] := by rfl

def publicSelect : Equiv.Perm Nat := ((((((((((((Equiv.refl Nat).trans (Equiv.swap 2 8)).trans (Equiv.swap 2 6)).trans (Equiv.swap 2 4)).trans (Equiv.swap 2 3)).trans (Equiv.swap 2 9)).trans (Equiv.swap 2 7)).trans (Equiv.swap 2 5)).trans (Equiv.swap 2 11)).trans (Equiv.swap 2 12)).trans (Equiv.swap 2 13)).trans (Equiv.swap 2 14)).trans (Equiv.swap 2 10)

set_option maxRecDepth 4096 in
theorem publicSelect_images : (List.range 15).map publicSelect = [0, 1, 8, 9, 3, 11, 4, 5, 6, 7, 2, 12, 13, 14, 10] := by rfl

end Cryptopals.P256SquareRenamings
