import SEASeriesMultiplyWork

set_option autoImplicit false

/-! A single semantic map for integer and modular coefficient arrays.
Normalization preservation is proved for the actual identity and ZMod
routes; it is never an answer or a coefficient-bound oracle. -/
namespace Cryptopals.SEASeriesStreams

open SEASeriesReductionWork SEAEtaPhase SEAEtaBinaryPower

variable {R : Type*} [CommRing R]

def stream (f : Int→+*R) (values : List Int) : Nat→R := fun i => f (values.getD i 0)

theorem mapped_getD (f : Int→+*R) (values : List Int) (i : Nat) :
    (values.map f).getD i 0=stream f values i := by
  simpa only [map_zero,stream] using (List.getD_map (l := values) (d := (0 : Int)) (n := i) f)

theorem mapped_get (f : Int→+*R) (values : List Int) (i : Fin (values.map f).length) :
    (values.map f).get i=stream f values i := by
  rw [← List.getD_eq_get _ (0 : R) i,mapped_getD]

theorem prefix_fixed (f : Int→+*R) (values : List Int) (precision : Nat) (length : values.length≤precision) :
    finitePrefix (stream f values) precision=stream f values := by
  funext n
  by_cases inside : n<precision
  · simp only [finitePrefix,inside,↓reduceIte]
  · simp only [finitePrefix,inside,↓reduceIte]
    change 0=f (values.getD n 0)
    rw [List.getD_eq_default values (0 : Int) (by omega),map_zero]

theorem multiply_stream (f : Int→+*R) (context : Context)
    (preserves : ∀ value, f (normalize context value)=f value)
    (left right : List Int) (precision : Nat) :
    stream f (SEASeriesMultiplyWork.multiply context left right precision).values=
      finiteMultiply (stream f left) (stream f right) precision := by
  funext n
  by_cases inside : n<precision
  · rw [stream,SEASeriesMultiplyWork.result_coefficient context left right precision n inside,preserves,
      SEASeriesMultiplyWork.coefficient_exact]
    simp only [finiteMultiply,finitePrefix,inside,↓reduceIte,convolutionCoefficient,map_sum,map_mul,stream]
  · have outside : (SEASeriesMultiplyWork.multiply context left right precision).values.length≤n := by
      rw [SEASeriesMultiplyWork.result_length]; omega
    simp only [stream,List.getD_eq_default _ _ outside,map_zero,finiteMultiply,finitePrefix,inside,↓reduceIte]

theorem integer_normalization (context : Context) (mode : context.modulus=none) (value : Int) :
    (RingHom.id Int) (normalize context value)=(RingHom.id Int) value := integer_exact context value mode

theorem modular_normalization (context : Context) (p : Nat) (mode : context.modulus=some p) (value : Int) :
    (Int.castRingHom (ZMod p)) (normalize context value)=(Int.castRingHom (ZMod p)) value := by
  rw [modular_exact context value p mode]
  exact SchoofIntBridge.cast_mod p value

theorem zero_array_getD (count index : Nat) : (List.replicate count (0 : Int)).getD index 0=0 := by
  by_cases inside : index<count
  · rw [List.getD_eq_getElem _ _ (by rw [List.length_replicate]; exact inside),List.getElem_replicate]
  · rw [List.getD_eq_default _ _ (by rw [List.length_replicate]; omega)]

theorem unit_stream (f : Int→+*R) (precision : Nat) :
    stream f (1::List.replicate (precision-1) 0)=SEAEtaPowerStreams.oneStream := by
  funext n
  cases n with
  | zero => simp only [stream,List.getD_cons_zero,map_one,SEAEtaPowerStreams.oneStream,↓reduceIte]
  | succ n => simp only [stream,List.getD_cons_succ,zero_array_getD,map_zero,SEAEtaPowerStreams.oneStream,Nat.add_one_ne_zero,↓reduceIte]

theorem stream_formal_agrees (f : Int→+*R) (values : List Int) (precision : Nat) :
    agrees precision (stream f values) (SEAEtaFormalLaurent.formalPower (stream f values)) := by
  intro n _
  simp only [SEAEtaFormalLaurent.formalPower,PowerSeries.coeff_mk]

end Cryptopals.SEASeriesStreams
