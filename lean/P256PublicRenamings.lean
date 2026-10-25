import WordRegisterRenaming

set_option autoImplicit false

/-! Computed physical register permutations; implicit MUL registers
and virtual word locations remain fixed. -/
namespace Cryptopals.P256PublicRenamings

def decodeFold0 : Equiv.Perm Nat := (((((((((Equiv.refl Nat).trans (Equiv.swap 2 4)).trans (Equiv.swap 2 6)).trans (Equiv.swap 2 8)).trans (Equiv.swap 2 3)).trans (Equiv.swap 2 5)).trans (Equiv.swap 2 7)).trans (Equiv.swap 11 12)).trans (Equiv.swap 11 13)).trans (Equiv.swap 11 14)

set_option maxRecDepth 4096 in
theorem decodeFold0_images : (List.range 15).map decodeFold0 = [0, 1, 4, 5, 6, 7, 8, 2, 3, 9, 10, 12, 13, 14, 11] := by rfl

def decodeFold1 : Equiv.Perm Nat := ((((((((((Equiv.refl Nat).trans (Equiv.swap 2 5)).trans (Equiv.swap 2 8)).trans (Equiv.swap 2 3)).trans (Equiv.swap 2 6)).trans (Equiv.swap 2 9)).trans (Equiv.swap 2 4)).trans (Equiv.swap 2 7)).trans (Equiv.swap 11 12)).trans (Equiv.swap 11 13)).trans (Equiv.swap 11 14)

set_option maxRecDepth 4096 in
theorem decodeFold1_images : (List.range 15).map decodeFold1 = [0, 1, 5, 6, 7, 8, 9, 2, 3, 4, 10, 12, 13, 14, 11] := by rfl

def decodeFold2 : Equiv.Perm Nat := (((((((((Equiv.refl Nat).trans (Equiv.swap 2 6)).trans (Equiv.swap 2 4)).trans (Equiv.swap 2 8)).trans (Equiv.swap 2 3)).trans (Equiv.swap 2 7)).trans (Equiv.swap 5 9)).trans (Equiv.swap 11 12)).trans (Equiv.swap 11 13)).trans (Equiv.swap 11 14)

set_option maxRecDepth 4096 in
theorem decodeFold2_images : (List.range 15).map decodeFold2 = [0, 1, 6, 7, 8, 9, 4, 2, 3, 5, 10, 12, 13, 14, 11] := by rfl

def decodeFold3 : Equiv.Perm Nat := ((((((((Equiv.refl Nat).trans (Equiv.swap 2 7)).trans (Equiv.swap 3 8)).trans (Equiv.swap 4 9)).trans (Equiv.swap 4 6)).trans (Equiv.swap 4 5)).trans (Equiv.swap 11 12)).trans (Equiv.swap 11 13)).trans (Equiv.swap 11 14)

set_option maxRecDepth 4096 in
theorem decodeFold3_images : (List.range 15).map decodeFold3 = [0, 1, 7, 8, 9, 4, 5, 2, 3, 6, 10, 12, 13, 14, 11] := by rfl

def decodeSelect : Equiv.Perm Nat := ((((((((((Equiv.refl Nat).trans (Equiv.swap 2 13)).trans (Equiv.swap 2 12)).trans (Equiv.swap 2 6)).trans (Equiv.swap 2 8)).trans (Equiv.swap 2 4)).trans (Equiv.swap 2 10)).trans (Equiv.swap 3 7)).trans (Equiv.swap 3 9)).trans (Equiv.swap 3 5)).trans (Equiv.swap 3 11)

set_option maxRecDepth 4096 in
theorem decodeSelect_images : (List.range 15).map decodeSelect = [0, 1, 13, 7, 10, 11, 8, 9, 4, 5, 2, 3, 6, 12, 14] := by rfl

def wideFold0 : Equiv.Perm Nat := (((((((((Equiv.refl Nat).trans (Equiv.swap 2 4)).trans (Equiv.swap 2 6)).trans (Equiv.swap 2 8)).trans (Equiv.swap 3 5)).trans (Equiv.swap 3 7)).trans (Equiv.swap 3 9)).trans (Equiv.swap 11 12)).trans (Equiv.swap 11 13)).trans (Equiv.swap 11 14)

set_option maxRecDepth 4096 in
theorem wideFold0_images : (List.range 15).map wideFold0 = [0, 1, 4, 5, 6, 7, 8, 9, 2, 3, 10, 12, 13, 14, 11] := by rfl

def wideFold1 : Equiv.Perm Nat := ((((((((Equiv.refl Nat).trans (Equiv.swap 2 5)).trans (Equiv.swap 2 8)).trans (Equiv.swap 3 6)).trans (Equiv.swap 3 9)).trans (Equiv.swap 4 7)).trans (Equiv.swap 11 12)).trans (Equiv.swap 11 13)).trans (Equiv.swap 11 14)

set_option maxRecDepth 4096 in
theorem wideFold1_images : (List.range 15).map wideFold1 = [0, 1, 5, 6, 7, 8, 9, 4, 2, 3, 10, 12, 13, 14, 11] := by rfl

def column1 : Equiv.Perm Nat := (((((Equiv.refl Nat).trans (Equiv.swap 4 5)).trans (Equiv.swap 4 6)).trans (Equiv.swap 4 7)).trans (Equiv.swap 4 8)).trans (Equiv.swap 4 9)

set_option maxRecDepth 4096 in
theorem column1_images : (List.range 15).map column1 = [0, 1, 2, 3, 5, 6, 7, 8, 9, 4, 10, 11, 12, 13, 14] := by rfl

def wideFold2 : Equiv.Perm Nat := (((((((((Equiv.refl Nat).trans (Equiv.swap 2 6)).trans (Equiv.swap 2 4)).trans (Equiv.swap 2 8)).trans (Equiv.swap 3 7)).trans (Equiv.swap 3 5)).trans (Equiv.swap 3 9)).trans (Equiv.swap 11 12)).trans (Equiv.swap 11 13)).trans (Equiv.swap 11 14)

set_option maxRecDepth 4096 in
theorem wideFold2_images : (List.range 15).map wideFold2 = [0, 1, 6, 7, 8, 9, 4, 5, 2, 3, 10, 12, 13, 14, 11] := by rfl

def column2 : Equiv.Perm Nat := ((((Equiv.refl Nat).trans (Equiv.swap 4 6)).trans (Equiv.swap 4 8)).trans (Equiv.swap 5 7)).trans (Equiv.swap 5 9)

set_option maxRecDepth 4096 in
theorem column2_images : (List.range 15).map column2 = [0, 1, 2, 3, 6, 7, 8, 9, 4, 5, 10, 11, 12, 13, 14] := by rfl

def wideFold3 : Equiv.Perm Nat := ((((((((((Equiv.refl Nat).trans (Equiv.swap 2 7)).trans (Equiv.swap 2 6)).trans (Equiv.swap 2 5)).trans (Equiv.swap 2 4)).trans (Equiv.swap 2 9)).trans (Equiv.swap 2 3)).trans (Equiv.swap 2 8)).trans (Equiv.swap 11 12)).trans (Equiv.swap 11 13)).trans (Equiv.swap 11 14)

set_option maxRecDepth 4096 in
theorem wideFold3_images : (List.range 15).map wideFold3 = [0, 1, 7, 8, 9, 4, 5, 6, 2, 3, 10, 12, 13, 14, 11] := by rfl

def column3 : Equiv.Perm Nat := (((Equiv.refl Nat).trans (Equiv.swap 4 7)).trans (Equiv.swap 5 8)).trans (Equiv.swap 6 9)

set_option maxRecDepth 4096 in
theorem column3_images : (List.range 15).map column3 = [0, 1, 2, 3, 7, 8, 9, 4, 5, 6, 10, 11, 12, 13, 14] := by rfl

def mulSelect : Equiv.Perm Nat := ((((((((((Equiv.refl Nat).trans (Equiv.swap 2 13)).trans (Equiv.swap 2 14)).trans (Equiv.swap 2 6)).trans (Equiv.swap 2 8)).trans (Equiv.swap 2 4)).trans (Equiv.swap 2 10)).trans (Equiv.swap 3 7)).trans (Equiv.swap 3 9)).trans (Equiv.swap 3 5)).trans (Equiv.swap 3 11)

set_option maxRecDepth 4096 in
theorem mulSelect_images : (List.range 15).map mulSelect = [0, 1, 13, 7, 10, 11, 8, 9, 4, 5, 2, 3, 12, 14, 6] := by rfl

end Cryptopals.P256PublicRenamings
