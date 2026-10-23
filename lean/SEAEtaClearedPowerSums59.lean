import SEAEtaIntegerNormalization59
import SEAEtaPowerStreams
import SEAEtaFiniteHostLoop

set_option autoImplicit false
set_option maxHeartbeats 1800000

/-! Powers of the actual cleared conjugates give the integer filtered
power-sum streams read by the source. The unit and reciprocal streams are
arbitrary integer streams; no inverse or exact-Newton premise is needed. -/
namespace Cryptopals.SEAEtaClearedPowerSums59

open SEAEtaPhase SEAEtaPhaseSeries59 SEAEtaIntegerNormalization59 SEAEtaIntegralNorm59

theorem cleared_twist_as_rescale {F : Type*} [Field F]
    (zeta : Fˣ) (weight r : Nat) (unit : Nat → Int) :
    clearedTwist zeta weight r unit =
      PowerSeries.C (((zeta^(-(weight:Int)) : Fˣ) : F)^r) *
        PowerSeries.rescale ((zeta:F)^r) ((PowerSeries.map (Int.castRingHom F)) (PowerSeries.mk unit)) := by
  apply PowerSeries.ext
  intro n
  simp only [clearedTwist,PowerSeries.coeff_mk,PowerSeries.coeff_C_mul,
    PowerSeries.coeff_rescale,PowerSeries.coeff_map]
  have phase : (zeta^((n:Int)-(weight:Int)))^r =
      (zeta^(-(weight:Int)))^r*(zeta^r)^n := by
    simp only [← zpow_natCast,← zpow_mul,← zpow_add]
    congr 1
    ring
  have value := congrArg (fun u : Fˣ => (u:F)) phase
  simp only [Units.val_mul,Units.val_pow_eq_pow_val] at value
  rw [value]
  change _ = ((zeta^(-(weight:Int)):Fˣ):F)^r * (((zeta:F)^r)^n*(unit n:F))
  ring

theorem cleared_twist_power {F : Type*} [Field F]
    (zeta : Fˣ) (weight r i : Nat) (unit : Nat → Int) :
    (clearedTwist zeta weight r unit)^i =
      clearedTwist zeta (weight*i) r (fun n => PowerSeries.coeff n ((PowerSeries.mk unit)^i)) := by
  have coefficients : PowerSeries.mk (fun n => PowerSeries.coeff n ((PowerSeries.mk unit)^i)) =
      (PowerSeries.mk unit)^i := by ext n; simp
  rw [cleared_twist_as_rescale,cleared_twist_as_rescale,coefficients,mul_pow]
  have mappedPower : (PowerSeries.rescale ((zeta:F)^r)
      ((PowerSeries.map (Int.castRingHom F)) (PowerSeries.mk unit)))^i =
      PowerSeries.rescale ((zeta:F)^r) ((PowerSeries.map (Int.castRingHom F)) ((PowerSeries.mk unit)^i)) := by
    rw [map_pow,map_pow]
  rw [mappedPower]
  congr 1
  rw [← map_pow]
  apply congrArg PowerSeries.C
  have phase : ((zeta^(-(weight:Int)))^r)^i=(zeta^(-((weight*i:Nat):Int)))^r := by
    simp only [← zpow_natCast,← zpow_mul]
    congr 1
    push_cast
    ring
  exact congrArg (fun u : Fˣ => (u:F)) phase

theorem ordinary_power_sum_coefficient {F : Type*} [Field F]
    (zeta : Fˣ) (ell weight : Nat) (primitive : IsPrimitiveRoot zeta ell)
    (unit : Nat → Int) (i n : Nat) :
    PowerSeries.coeff n (∑ r : Fin ell, (clearedTwist zeta weight r.val unit)^i) =
      if (ell:Int) ∣ (n:Int)-(weight*i:Nat) then
        (ell:F)*(PowerSeries.coeff n ((PowerSeries.mk unit)^i) : Int) else 0 := by
  classical
  simp_rw [cleared_twist_power]
  simp only [map_sum,clearedTwist,PowerSeries.coeff_mk]
  rw [Fin.sum_univ_eq_sum_range (fun r : Nat =>
    ((zeta^((n:Int)-(weight*i:Nat)):Fˣ):F)^r*
      (PowerSeries.coeff n ((PowerSeries.mk unit)^i):Int)) ell]
  exact coefficient_filter zeta ell primitive _ _

noncomputable def ordinaryNormalized (ell weight : Nat) (unit : Nat → Int) (i : Nat) : PowerSeries Int :=
  PowerSeries.C (ell:Int)*normalizedSeries ell (weight*i) ((PowerSeries.mk unit)^i)

theorem ordinary_power_sum_normalized {F : Type*} [Field F]
    (zeta : Fˣ) (ell weight : Nat) (positive : 0<ell) (primitive : IsPrimitiveRoot zeta ell)
    (unit : Nat → Int) (i : Nat) :
    (∑ r : Fin ell, (clearedTwist zeta weight r.val unit)^i) =
      (PowerSeries.expand ell (Nat.ne_of_gt positive)
        ((PowerSeries.map (Int.castRingHom F)) (ordinaryNormalized ell weight unit i)))*
          PowerSeries.X^((weight*i)%ell) := by
  classical
  let S := ∑ r : Fin ell, (clearedTwist zeta weight r.val unit)^i
  have support (n : Nat) (outside : phaseIndex ell (weight*i) n≠0) : PowerSeries.coeff n S=0 := by
    have indivisible : ¬(ell:Int) ∣ (n:Int)-(weight*i:Nat) := by
      intro divides
      apply outside
      unfold phaseIndex
      rw [Int.emod_eq_zero_of_dvd divides]
      rfl
    rw [ordinary_power_sum_coefficient zeta ell weight primitive unit i n,ite_eq_right indivisible]
  have normalized : normalizedSeries ell (weight*i) S =
      (PowerSeries.map (Int.castRingHom F)) (ordinaryNormalized ell weight unit i) := by
    apply PowerSeries.ext
    intro n
    have congruence : weight*i ≡ ell*n+(weight*i)%ell [MOD ell] := by
      simp [Nat.ModEq,Nat.add_mod]
    have divides := Nat.modEq_iff_dvd.mp congruence
    simp only [normalizedSeries,PowerSeries.coeff_mk,S]
    rw [ordinary_power_sum_coefficient zeta ell weight primitive unit i _,ite_eq_left divides]
    rw [PowerSeries.coeff_map,ordinaryNormalized,PowerSeries.coeff_C_mul,
      normalizedSeries,PowerSeries.coeff_mk]
    simp only [map_mul,map_natCast]
    rfl
  have expanded := phase_supported_expansion ell (weight*i) positive S support
  rw [normalized] at expanded
  exact expanded

noncomputable def exceptionalNormalized (ell weight : Nat) (scale : Int)
    (reciprocal : PowerSeries Int) (i : Nat) : PowerSeries Int :=
  PowerSeries.C (scale^i)*reciprocal^i*PowerSeries.X^(weight*i+(weight*i)/ell)

theorem exceptional_power_normalized (ell weight : Nat) (positive : 0<ell) (scale : Int)
    (reciprocal : PowerSeries Int) (i : Nat) :
    (exceptionalCleared ell weight positive scale reciprocal)^i =
      (PowerSeries.expand ell (Nat.ne_of_gt positive) (exceptionalNormalized ell weight scale reciprocal i))*
        PowerSeries.X^((weight*i)%ell) := by
  have index : ell*(weight*i+(weight*i)/ell)+(weight*i)%ell=((ell+1)*weight)*i := by
    calc
      _=ell*(weight*i)+((weight*i)%ell+ell*((weight*i)/ell)) := by ring
      _=_ := by rw [Nat.mod_add_div]; ring
  calc
    _ = PowerSeries.C (scale^i)*(PowerSeries.expand ell (Nat.ne_of_gt positive) (reciprocal^i))*
        PowerSeries.X^(((ell+1)*weight)*i) := by
      simp only [exceptionalCleared,mul_pow,map_pow,← pow_mul]
      ring
    _ = PowerSeries.C (scale^i)*(PowerSeries.expand ell (Nat.ne_of_gt positive) (reciprocal^i))*
        PowerSeries.X^(ell*(weight*i+(weight*i)/ell)+(weight*i)%ell) := by rw [index]
    _ = _ := by
      simp only [exceptionalNormalized,map_mul,PowerSeries.expand_C,map_pow,
        PowerSeries.expand_X,pow_add,← pow_mul]
      ring

noncomputable def normalizedPowerSum (ell weight : Nat) (unit : Nat → Int) (scale : Int)
    (reciprocal : PowerSeries Int) (i : Nat) : PowerSeries Int :=
  ordinaryNormalized ell weight unit i+exceptionalNormalized ell weight scale reciprocal i

theorem full_power_sum_normalized {F : Type*} [Field F]
    (zeta : Fˣ) (ell weight : Nat) (positive : 0<ell) (primitive : IsPrimitiveRoot zeta ell)
    (unit : Nat → Int) (scale : Int) (reciprocal : PowerSeries Int) (i : Nat) :
    SEAEtaNewton.powerSum (clearedRoots zeta ell weight unit
      (exceptionalCleared ell weight positive scale reciprocal)) i =
      (PowerSeries.expand ell (Nat.ne_of_gt positive)
        ((PowerSeries.map (Int.castRingHom F)) (normalizedPowerSum ell weight unit scale reciprocal i)))*
          PowerSeries.X^((weight*i)%ell) := by
  classical
  rw [SEAEtaNewton.powerSum,Fintype.sum_option]
  change ((PowerSeries.map (Int.castRingHom F)) (exceptionalCleared ell weight positive scale reciprocal))^i+
    (∑ r : Fin ell, (clearedTwist zeta weight r.val unit)^i)=_
  rw [← map_pow,exceptional_power_normalized,ordinary_power_sum_normalized zeta ell weight positive primitive unit i]
  rw [map_mul,PowerSeries.map_expand,map_pow]
  simp only [normalizedPowerSum,map_add,PowerSeries.map_X]
  ring

theorem normalized_power_sum_cell (ell weight : Nat) (unit : Nat → Int) (scale : Int)
    (reciprocal : PowerSeries Int) (i n : Nat) :
    PowerSeries.coeff n (normalizedPowerSum ell weight unit scale reciprocal i) =
      (ell:Int)*PowerSeries.coeff (sourceIndex ell weight i n) ((PowerSeries.mk unit)^i)+
        if weight*i+(weight*i)/ell≤n then
          scale^i*PowerSeries.coeff (n-(weight*i+(weight*i)/ell)) (reciprocal^i) else 0 := by
  simp only [normalizedPowerSum,map_add,ordinaryNormalized,PowerSeries.coeff_C_mul,
    normalizedSeries,PowerSeries.coeff_mk,exceptionalNormalized,PowerSeries.coeff_mul_X_pow']
  rw [Nat.mul_comm weight i]
  rfl

theorem finite_target_cell_is_normalized_power_sum (ell s v i precision n : Nat)
    (positive : 0<ell) (inside : n<precision) :
    let unit := SEAEtaFormalUnit.sourceUnitCell (R := Int) (ell*precision) ell s
    let reciprocal := inverseUnitCoefficient (finitePrefix unit precision)
    PowerSeries.coeff n (normalizedPowerSum ell v unit ((ell:Int)^s) (PowerSeries.mk reciprocal) i) =
      SEAEtaFiniteHostLoop.finiteTargetCell (R := Int) ell s v i precision n := by
  dsimp only
  rw [normalized_power_sum_cell,SEAEtaFiniteHostLoop.finite_target_cell_eq_target_cell
    ell s v i precision n positive inside]
  simp only [SEAEtaTargetRowSpecialization.targetCell,SEAEtaPowerStreams.power_stream_coefficient,
    SEAEtaFormalLaurent.formalPower,pow_mul,Nat.mul_comm v i]

end Cryptopals.SEAEtaClearedPowerSums59
