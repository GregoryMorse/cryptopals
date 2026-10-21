import ConcreteChallenge60Base

/-! Kernel-checked short-Weierstrass scalar certificate for the published
    Challenge 60 public point. Independent of the x-only ladder checkpoint. -/
namespace Cryptopals.ConcreteChallenge60PublicPoint

open Cryptopals.ConcreteCurve

set_option maxRecDepth 100000 in
set_option maxHeartbeats 0 in
private def point1 : (curve 11279326).Point := by
  letI : (curve 11279326).IsElliptic := base_elliptic
  exact .some 226202575427721800821081055560114535685 135168380450292539107458227305233059343
    ((curve 11279326).equation_iff_nonsingular.mp
      (((curve 11279326).equation_iff 226202575427721800821081055560114535685 135168380450292539107458227305233059343).mpr
        (by decide +kernel)))

set_option maxRecDepth 100000 in
set_option maxHeartbeats 0 in
theorem scalar_stage_1 :
    4137 • challenge60BasePoint = point1 := by
  decide +kernel

set_option maxRecDepth 100000 in
set_option maxHeartbeats 0 in
private def point2 : (curve 11279326).Point := by
  letI : (curve 11279326).IsElliptic := base_elliptic
  exact .some 44419996573310649732070041759084419978 56796472884631687085357584001524814068
    ((curve 11279326).equation_iff_nonsingular.mp
      (((curve 11279326).equation_iff 44419996573310649732070041759084419978 56796472884631687085357584001524814068).mpr
        (by decide +kernel)))

set_option maxRecDepth 100000 in
set_option maxHeartbeats 0 in
theorem scalar_stage_2 :
    65536 • point1 + 34388 • challenge60BasePoint = point2 := by
  decide +kernel

set_option maxRecDepth 100000 in
set_option maxHeartbeats 0 in
private def point3 : (curve 11279326).Point := by
  letI : (curve 11279326).IsElliptic := base_elliptic
  exact .some 198442191369412895904465469925847205678 132889193722411292067424493110190193683
    ((curve 11279326).equation_iff_nonsingular.mp
      (((curve 11279326).equation_iff 198442191369412895904465469925847205678 132889193722411292067424493110190193683).mpr
        (by decide +kernel)))

set_option maxRecDepth 100000 in
set_option maxHeartbeats 0 in
theorem scalar_stage_3 :
    65536 • point2 + 34325 • challenge60BasePoint = point3 := by
  decide +kernel

set_option maxRecDepth 100000 in
set_option maxHeartbeats 0 in
private def point4 : (curve 11279326).Point := by
  letI : (curve 11279326).IsElliptic := base_elliptic
  exact .some 224498141935397168280117559441003628880 185239010993308799502466874793704763798
    ((curve 11279326).equation_iff_nonsingular.mp
      (((curve 11279326).equation_iff 224498141935397168280117559441003628880 185239010993308799502466874793704763798).mpr
        (by decide +kernel)))

set_option maxRecDepth 100000 in
set_option maxHeartbeats 0 in
theorem scalar_stage_4 :
    65536 • point3 + 51281 • challenge60BasePoint = point4 := by
  decide +kernel

set_option maxRecDepth 100000 in
set_option maxHeartbeats 0 in
private def point5 : (curve 11279326).Point := by
  letI : (curve 11279326).IsElliptic := base_elliptic
  exact .some 187620444653775913772219047419182196468 24540622971894905682692244864601007321
    ((curve 11279326).equation_iff_nonsingular.mp
      (((curve 11279326).equation_iff 187620444653775913772219047419182196468 24540622971894905682692244864601007321).mpr
        (by decide +kernel)))

set_option maxRecDepth 100000 in
set_option maxHeartbeats 0 in
theorem scalar_stage_5 :
    65536 • point4 + 25000 • challenge60BasePoint = point5 := by
  decide +kernel

set_option maxRecDepth 100000 in
set_option maxHeartbeats 0 in
private def point6 : (curve 11279326).Point := by
  letI : (curve 11279326).IsElliptic := base_elliptic
  exact .some 24897935351304072007201809109543047661 204566243683268586084999166389062814114
    ((curve 11279326).equation_iff_nonsingular.mp
      (((curve 11279326).equation_iff 24897935351304072007201809109543047661 204566243683268586084999166389062814114).mpr
        (by decide +kernel)))

set_option maxRecDepth 100000 in
set_option maxHeartbeats 0 in
theorem scalar_stage_6 :
    65536 • point5 + 5986 • challenge60BasePoint = point6 := by
  decide +kernel

set_option maxRecDepth 100000 in
set_option maxHeartbeats 0 in
private def point7 : (curve 11279326).Point := by
  letI : (curve 11279326).IsElliptic := base_elliptic
  exact .some 41480091694897619114785714226037037245 181703486202923652183932223882153507688
    ((curve 11279326).equation_iff_nonsingular.mp
      (((curve 11279326).equation_iff 41480091694897619114785714226037037245 181703486202923652183932223882153507688).mpr
        (by decide +kernel)))

set_option maxRecDepth 100000 in
set_option maxHeartbeats 0 in
theorem scalar_stage_7 :
    65536 • point6 + 61747 • challenge60BasePoint = point7 := by
  decide +kernel

set_option maxRecDepth 100000 in
set_option maxHeartbeats 0 in
private def point8 : (curve 11279326).Point := by
  letI : (curve 11279326).IsElliptic := base_elliptic
  exact .some 33407133942594385279496758289641341060 7305561564046818978841193329442751183
    ((curve 11279326).equation_iff_nonsingular.mp
      (((curve 11279326).equation_iff 33407133942594385279496758289641341060 7305561564046818978841193329442751183).mpr
        (by decide +kernel)))

set_option maxRecDepth 100000 in
set_option maxHeartbeats 0 in
theorem scalar_stage_8 :
    65536 • point7 + 61453 • challenge60BasePoint = point8 := by
  decide +kernel

theorem published_public_point :
    21483256643308447154063720556140949517 • challenge60BasePoint = point8 := by
  have prefix1 : 4137 • challenge60BasePoint = point1 := by
    exact scalar_stage_1
  have prefix2 : 271156820 • challenge60BasePoint = point2 := by
    have split : 271156820 = 65536 * 4137 + 34388 := by decide
    rw [split, Nat.mul_comm 65536 4137, add_nsmul, mul_nsmul, prefix1]
    exact scalar_stage_2
  have prefix3 : 17770533389845 • challenge60BasePoint = point3 := by
    have split : 17770533389845 = 65536 * 271156820 + 34325 := by decide
    rw [split, Nat.mul_comm 65536 271156820, add_nsmul, mul_nsmul, prefix2]
    exact scalar_stage_3
  have prefix4 : 1164609676236933201 • challenge60BasePoint = point4 := by
    have split : 1164609676236933201 = 65536 * 17770533389845 + 51281 := by decide
    rw [split, Nat.mul_comm 65536 17770533389845, add_nsmul, mul_nsmul, prefix3]
    exact scalar_stage_4
  have prefix5 : 76323859741863654285736 • challenge60BasePoint = point5 := by
    have split : 76323859741863654285736 = 65536 * 1164609676236933201 + 25000 := by decide
    rw [split, Nat.mul_comm 65536 1164609676236933201, add_nsmul, mul_nsmul, prefix4]
    exact scalar_stage_5
  have prefix6 : 5001960472042776447270000482 • challenge60BasePoint = point6 := by
    have split : 5001960472042776447270000482 = 65536 * 76323859741863654285736 + 5986 := by decide
    rw [split, Nat.mul_comm 65536 76323859741863654285736, add_nsmul, mul_nsmul, prefix5]
    exact scalar_stage_6
  have prefix7 : 327808481495795397248286751650099 • challenge60BasePoint = point7 := by
    have split : 327808481495795397248286751650099 = 65536 * 5001960472042776447270000482 + 61747 := by decide
    rw [split, Nat.mul_comm 65536 5001960472042776447270000482, add_nsmul, mul_nsmul, prefix6]
    exact scalar_stage_7
  have split : 21483256643308447154063720556140949517 = 65536 * 327808481495795397248286751650099 + 61453 := by decide
  rw [split, Nat.mul_comm 65536 327808481495795397248286751650099, add_nsmul, mul_nsmul, prefix7]
  exact scalar_stage_8

theorem published_public_xRep :
    (21483256643308447154063720556140949517 •
      challenge60BasePoint).xRep =
      ![(33407133942594385279496758289641341060 : F), 1] := by
  rw [published_public_point]
  rfl

end Cryptopals.ConcreteChallenge60PublicPoint
