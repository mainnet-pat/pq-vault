import CashVM.Semantics

/-!
# CashVM `BCH_2026_05` Executable Self-Tests

Concrete `#guard`-checked executable tests and kernel-checked `ScriptNum` / opcode proofs
verifying core `BCH_2026_05` CashVM behaviors.
-/

namespace CashVM.SelfTest

/-- Deterministic mock crypto oracle for unit self-tests. -/
def testOracle : CryptoOracle where
  sha256 b := bytesToBA ([0xaa] ++ baToBytes b)
  hash256 b := bytesToBA ([0xbb, 0xcc] ++ baToBytes b)
  checkSig sig pk := baToBytes sig == [0x11, 0x22, 0x61] && baToBytes pk == [0x02, 0x99]
  checkDataSig sig msg pk :=
    baToBytes sig == [0x11, 0x22] && baToBytes msg == [0xde, 0xad] && baToBytes pk == [0x02, 0x99]

def runTest (prog : Program) (initStack : List Bytes := []) (fuel : Nat := 64) :
    Except VmError (List Bytes) :=
  match evalProgram testOracle fuel prog { stack := initStack } with
  | .ok st => .ok st.stack
  | .error e => .error e

instance : BEq (Except VmError (List Bytes)) where
  beq
    | .ok a, .ok b => a == b
    | .error a, .error b => a == b
    | _, _ => false

-- 1. ScriptNum roundtrip, negative zero, and minimality checks
#guard encodeScriptNum 0 == []
#guard encodeScriptNum 128 == [0x80, 0x00]
#guard encodeScriptNum (-128) == [0x80, 0x80]
#guard encodeScriptNum 1024 == [0x00, 0x04]
#guard decodeScriptNum [0x00, 0x80] == 0
#guard isMinimalScriptNum [0x80] == false
#guard isMinimalScriptNum [0x80, 0x00] == true

theorem test_scriptnum_zero : encodeScriptNum 0 = [] := rfl
theorem test_scriptnum_decode_neg_zero : decodeScriptNum [0x00, 0x80] = 0 := rfl
theorem test_minimal_neg_zero_false : isMinimalScriptNum [0x80] = false := rfl
theorem test_minimal_pos128_true : isMinimalScriptNum [0x80, 0x00] = true := rfl

-- 2. OP_NUM2BIN & OP_BIN2NUM (including <0> <4> OP_NUM2BIN and negative sign extension)
#guard runTest [.op0, .opNum 4, .opNum2Bin] == .ok [[0x00, 0x00, 0x00, 0x00]]
#guard runTest [.opNum (-1), .opNum 4, .opNum2Bin] == .ok [[0x01, 0x00, 0x00, 0x80]]
#guard runTest [.opPush [0x01, 0x00, 0x00, 0x80], .opBin2Num] == .ok [[0x81]]

-- 3. OP_SPLIT & OP_CAT
#guard runTest [.opPush [0x01, 0x02, 0x03, 0x04], .opNum 2, .opSplit, .opCat] ==
  .ok [[0x01, 0x02, 0x03, 0x04]]

-- 4. OP_AND & OP_RSHIFTNUM (floor toward -∞: -1 >> 1 = -1, 5 >> 1 = 2)
#guard runTest [.opPush [0xf0, 0x0f], .opPush [0x3c, 0x3c], .opAnd] == .ok [[0x30, 0x0c]]
#guard runTest [.opNum 5, .op1, .opRShiftNum] == .ok [[0x02]]
#guard runTest [.opNum (-1), .op1, .opRShiftNum] == .ok [[0x81]]

-- 5. OP_SHA256, OP_HASH256, OP_CHECKSIGVERIFY, OP_CHECKDATASIGVERIFY
#guard runTest [.opPush [0x42], .opSha256, .opHash256] == .ok [[0xbb, 0xcc, 0xaa, 0x42]]
#guard runTest
  [ .opPush [0x11, 0x22, 0x61], .opPush [0x02, 0x99], .opCheckSigVerify
  , .opPush [0x11, 0x22], .opPush [0xde, 0xad], .opPush [0x02, 0x99], .opCheckDataSigVerify
  , .op1 ] == .ok [[0x01]]
#guard runTest [.opPush [0x00, 0x22, 0x61], .opPush [0x02, 0x99], .opCheckSigVerify] ==
  .error .checkSigVerifyFailed

-- 6. CHIP-2025-05 OP_DEFINE / OP_INVOKE and overwrite rejection
#guard runTest
  [ .opPush [0x50, 0x51], .opDefine [.opDup, .opAdd]
  , .opNum 21, .opPush [0x50, 0x51], .opInvoke ] == .ok [[0x2a]]
#guard runTest
  [ .opPush [0x50, 0x51], .opDefine [.op1]
  , .opPush [0x50, 0x51], .opDefine [.op0] ] == .error .functionOverwriteDisallowed

-- 7. Bounded OP_BEGIN .. OP_UNTIL (sum 1 + 2 + 3 + 4 = 10)
#guard runTest
  [ .opNum 0, .opNum 4
  , .opBeginUntil
      [ .opSwap, .opOver, .opAdd, .opSwap
      , .op1Sub, .opDup, .opNot ]
  , .opDrop ] == .ok [[0x0a]]

-- 8. Consensus OP_IF without MINIMALIF accepts [0x02] as true
#guard runTest [.opPush [0x02], .opIf [.opNum 7] [.opNum 9]] == .ok [[0x07]]

-- Kernel-checked proof of OP_DEFINE + OP_INVOKE execution
theorem test_define_invoke_proved :
    runTest
      [ .opPush [0x50, 0x51], .opDefine [.opDup, .opAdd]
      , .opNum 21, .opPush [0x50, 0x51], .opInvoke ] = .ok [encodeScriptNum 42] := by
  simp [runTest, evalProgram_cons, evalProgram_nil, evalOpcode, evalSimple, lookupFn,
    Opcode.opNum, decode_encode_roundtrip, maxFnIdSize, maxControlDepth]

end CashVM.SelfTest
