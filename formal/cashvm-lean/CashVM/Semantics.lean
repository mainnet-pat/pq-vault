import CashVM.ScriptNum

/-!
# CashVM `BCH_2026_05` Operational Semantics

Formalizes the core Bitcoin Cash May 2026 (Upgrade 12 / `BCH_2026_05`) virtual machine:
- Structured `Opcode` AST covering stack manipulation, arithmetic, shifts, byte ops,
  bitwise ops, hashing, `OP_CHECKSIG(VERIFY)`, `OP_CHECKDATASIG(VERIFY)`, `OP_IF/ELSE/ENDIF`,
  bounded `OP_BEGIN/UNTIL` loops, and `OP_DEFINE/OP_INVOKE` subroutines.
- Exact consensus semantics (WITHOUT `SCRIPT_VERIFY_MINIMALIF`, matching BCHN consensus).
- Deterministic pure evaluator `evalProgram` parameterized by an abstract `CryptoOracle`.
-/

namespace CashVM

/-- Maximum allowed control-flow nesting depth in `BCH_2026_05` (`CHIP-2025-05`). -/
def maxControlDepth : Nat := 100

/-- Maximum function identifier byte length in `BCH_2026_05` (`CHIP-2025-05`). -/
def maxFnIdSize : Nat := 7

/-- Abstract cryptographic & introspection oracle parameterizing CashVM execution. -/
structure CryptoOracle where
  sha256         : ByteArray → ByteArray
  hash256        : ByteArray → ByteArray
  hash160        : ByteArray → ByteArray := fun b => sha256 b
  checkSig       : ByteArray → ByteArray → Bool
  checkDataSig   : ByteArray → ByteArray → ByteArray → Bool
  activeBytecode : Bytes := []
  inputIndex     : Nat := 0
  utxoBytecode   : Nat → Option Bytes := fun _ => none

/-- Convenience byte-list wrappers over `CryptoOracle`. -/
def CryptoOracle.sha256Bytes (o : CryptoOracle) (bs : Bytes) : Bytes :=
  baToBytes (o.sha256 (bytesToBA bs))

def CryptoOracle.hash256Bytes (o : CryptoOracle) (bs : Bytes) : Bytes :=
  baToBytes (o.hash256 (bytesToBA bs))

def CryptoOracle.hash160Bytes (o : CryptoOracle) (bs : Bytes) : Bytes :=
  baToBytes (o.hash160 (bytesToBA bs))

def CryptoOracle.checkSigBytes (o : CryptoOracle) (sig pk : Bytes) : Bool :=
  o.checkSig (bytesToBA sig) (bytesToBA pk)

def CryptoOracle.checkDataSigBytes (o : CryptoOracle) (sig msg pk : Bytes) : Bool :=
  o.checkDataSig (bytesToBA sig) (bytesToBA msg) (bytesToBA pk)

/-- Core `BCH_2026_05` CashVM instruction AST. -/
inductive Opcode where
  -- Data pushes
  | opPush (data : Bytes)
  -- Stack manipulation
  | opDup
  | opDrop
  | opSwap
  | opOver
  | opRot
  | opNip
  | opTuck
  | opPick
  | opRoll
  | op2Drop
  | op2Dup
  | op2Swap
  | opToAltStack
  | opFromAltStack
  | opSize
  | opReverseBytes
  -- Verification & equality
  | opVerify
  | opEqual
  | opEqualVerify
  | opNumEqual
  | opNumEqualVerify
  -- Arithmetic & shifts (BCH_2026_05 BigInt)
  | opAdd
  | opSub
  | op1Add
  | op1Sub
  | opMul
  | opLessThan
  | opGreaterThan
  | opLessThanOrEqual
  | opGreaterThanOrEqual
  | opNot
  | opLShiftNum
  | opRShiftNum
  -- Byte string & conversions
  | opNum2Bin
  | opBin2Num
  | opSplit
  | opCat
  -- Bitwise
  | opAnd
  | opOr
  | opXor
  -- Cryptography & introspection
  | opSha256
  | opHash256
  | opHash160
  | opCheckSig
  | opCheckSigVerify
  | opCheckDataSig
  | opCheckDataSigVerify
  | opActiveBytecode
  | opInputIndex
  | opUtxoBytecode
  -- Control flow & CHIP-2025-05 functions
  | opIf (thenBranch : List Opcode) (elseBranch : List Opcode)
  | opBeginUntil (body : List Opcode)
  | opDefine (body : List Opcode)
  | opInvoke
  deriving Repr, BEq

/-- A CashVM program is a list of instructions. -/
abbrev Program := List Opcode

/-- Push convenience constructors matching BCH script opcodes. -/
def Opcode.op0 : Opcode := .opPush []
def Opcode.op1 : Opcode := .opPush [0x01]
def Opcode.op8 : Opcode := .opPush [0x08]
def Opcode.opNum (n : Int) : Opcode := .opPush (encodeScriptNum n)

/-- Function table mapping function IDs (`Bytes`, ≤ 7 bytes) to subroutine bodies. -/
abbrev FnTable := List (Bytes × Program)

/-- CashVM execution state. Stack head is top-of-stack. -/
structure VmState where
  stack        : List Bytes := []
  altstack     : List Bytes := []
  fnTable      : FnTable    := []
  controlDepth : Nat        := 0
  deriving Repr, BEq

/-- CashVM deterministic failure reasons (matching BCHN `ScriptError`). -/
inductive VmError where
  | stackUnderflow
  | altstackUnderflow
  | invalidStackIndex
  | invalidInputIndex
  | invalidSplitRange
  | invalidBitShift
  | invalidOperandSize
  | impossibleEncoding
  | verifyFailed
  | equalVerifyFailed
  | numEqualVerifyFailed
  | checkSigVerifyFailed
  | checkDataSigVerifyFailed
  | controlDepthExceeded
  | invalidFunctionId
  | functionOverwriteDisallowed
  | undefinedFunction
  | outOfFuel
  deriving Repr, BEq, DecidableEq

/-- Remove the `n`-th element (0 = head) from a list, returning `(elem, remaining)`. -/
def removeAt {α : Type} : Nat → List α → Option (α × List α)
  | _, [] => none
  | 0, x :: xs => some (x, xs)
  | n + 1, x :: xs =>
    match removeAt n xs with
    | none => none
    | some (y, ys) => some (y, x :: ys)

/-- Look up a function ID in `FnTable`. -/
def lookupFn (tbl : FnTable) (fnId : Bytes) : Option Program :=
  match tbl with
  | [] => none
  | (k, v) :: rest => if k == fnId then some v else lookupFn rest fnId

/-- Canonical BCH boolean stack push (`[0x01]` for true, `[]` for false). -/
def boolToBytes (b : Bool) : Bytes :=
  if b then [0x01] else []

/-- Zip two equal-length byte lists with a bitwise binary operator. -/
def bitwiseZip (f : UInt8 → UInt8 → UInt8) (a b : Bytes) : Option Bytes :=
  if a.length == b.length then
    some (List.zipWith f a b)
  else
    none

/-- Pure single-step evaluation for non-control-flow opcodes. -/
def evalSimple (oracle : CryptoOracle) (op : Opcode) (st : VmState) : Except VmError VmState :=
  match op with
  | .opPush data => .ok { st with stack := data :: st.stack }
  | .opDup =>
    match st.stack with
    | a :: rest => .ok { st with stack := a :: a :: rest }
    | _ => .error .stackUnderflow
  | .opDrop =>
    match st.stack with
    | _ :: rest => .ok { st with stack := rest }
    | _ => .error .stackUnderflow
  | .opSwap =>
    match st.stack with
    | a :: b :: rest => .ok { st with stack := b :: a :: rest }
    | _ => .error .stackUnderflow
  | .opOver =>
    match st.stack with
    | a :: b :: rest => .ok { st with stack := b :: a :: b :: rest }
    | _ => .error .stackUnderflow
  | .opRot =>
    match st.stack with
    | a :: b :: c :: rest => .ok { st with stack := c :: a :: b :: rest }
    | _ => .error .stackUnderflow
  | .opNip =>
    match st.stack with
    | a :: _ :: rest => .ok { st with stack := a :: rest }
    | _ => .error .stackUnderflow
  | .opTuck =>
    match st.stack with
    | a :: b :: rest => .ok { st with stack := a :: b :: a :: rest }
    | _ => .error .stackUnderflow
  | .opPick =>
    match st.stack with
    | idxBytes :: rest =>
      let idx := decodeScriptNum idxBytes
      if idx < 0 then .error .invalidStackIndex
      else
        match rest[idx.toNat]? with
        | some v => .ok { st with stack := v :: rest }
        | none => .error .invalidStackIndex
    | _ => .error .stackUnderflow
  | .opRoll =>
    match st.stack with
    | idxBytes :: rest =>
      let idx := decodeScriptNum idxBytes
      if idx < 0 then .error .invalidStackIndex
      else
        match removeAt idx.toNat rest with
        | some (v, rest') => .ok { st with stack := v :: rest' }
        | none => .error .invalidStackIndex
    | _ => .error .stackUnderflow
  | .op2Drop =>
    match st.stack with
    | _ :: _ :: rest => .ok { st with stack := rest }
    | _ => .error .stackUnderflow
  | .op2Dup =>
    match st.stack with
    | a :: b :: rest => .ok { st with stack := a :: b :: a :: b :: rest }
    | _ => .error .stackUnderflow
  | .op2Swap =>
    match st.stack with
    | d :: c :: b :: a :: rest => .ok { st with stack := b :: a :: d :: c :: rest }
    | _ => .error .stackUnderflow
  | .opToAltStack =>
    match st.stack with
    | a :: rest => .ok { st with stack := rest, altstack := a :: st.altstack }
    | _ => .error .stackUnderflow
  | .opFromAltStack =>
    match st.altstack with
    | a :: arest => .ok { st with stack := a :: st.stack, altstack := arest }
    | _ => .error .altstackUnderflow
  | .opSize =>
    match st.stack with
    | a :: rest => .ok { st with stack := encodeScriptNum a.length :: a :: rest }
    | _ => .error .stackUnderflow
  | .opReverseBytes =>
    match st.stack with
    | a :: rest => .ok { st with stack := a.reverse :: rest }
    | _ => .error .stackUnderflow
  | .opVerify =>
    match st.stack with
    | a :: rest =>
      if castToBool a then .ok { st with stack := rest }
      else .error .verifyFailed
    | _ => .error .stackUnderflow
  | .opEqual =>
    match st.stack with
    | b :: a :: rest => .ok { st with stack := boolToBytes (a == b) :: rest }
    | _ => .error .stackUnderflow
  | .opEqualVerify =>
    match st.stack with
    | b :: a :: rest =>
      if a == b then .ok { st with stack := rest }
      else .error .equalVerifyFailed
    | _ => .error .stackUnderflow
  | .opNumEqual =>
    match st.stack with
    | b :: a :: rest =>
      .ok { st with stack := boolToBytes (decodeScriptNum a == decodeScriptNum b) :: rest }
    | _ => .error .stackUnderflow
  | .opNumEqualVerify =>
    match st.stack with
    | b :: a :: rest =>
      if decodeScriptNum a == decodeScriptNum b then .ok { st with stack := rest }
      else .error .numEqualVerifyFailed
    | _ => .error .stackUnderflow
  | .opAdd =>
    match st.stack with
    | b :: a :: rest =>
      .ok { st with stack := encodeScriptNum (decodeScriptNum a + decodeScriptNum b) :: rest }
    | _ => .error .stackUnderflow
  | .opSub =>
    match st.stack with
    | b :: a :: rest =>
      .ok { st with stack := encodeScriptNum (decodeScriptNum a - decodeScriptNum b) :: rest }
    | _ => .error .stackUnderflow
  | .op1Add =>
    match st.stack with
    | a :: rest => .ok { st with stack := encodeScriptNum (decodeScriptNum a + 1) :: rest }
    | _ => .error .stackUnderflow
  | .op1Sub =>
    match st.stack with
    | a :: rest => .ok { st with stack := encodeScriptNum (decodeScriptNum a - 1) :: rest }
    | _ => .error .stackUnderflow
  | .opMul =>
    match st.stack with
    | b :: a :: rest =>
      .ok { st with stack := encodeScriptNum (decodeScriptNum a * decodeScriptNum b) :: rest }
    | _ => .error .stackUnderflow
  | .opLessThan =>
    match st.stack with
    | b :: a :: rest =>
      .ok { st with stack := boolToBytes (decide (decodeScriptNum a < decodeScriptNum b)) :: rest }
    | _ => .error .stackUnderflow
  | .opGreaterThan =>
    match st.stack with
    | b :: a :: rest =>
      .ok { st with stack := boolToBytes (decide (decodeScriptNum a > decodeScriptNum b)) :: rest }
    | _ => .error .stackUnderflow
  | .opLessThanOrEqual =>
    match st.stack with
    | b :: a :: rest =>
      .ok { st with stack := boolToBytes (decide (decodeScriptNum a ≤ decodeScriptNum b)) :: rest }
    | _ => .error .stackUnderflow
  | .opGreaterThanOrEqual =>
    match st.stack with
    | b :: a :: rest =>
      .ok { st with stack := boolToBytes (decide (decodeScriptNum a ≥ decodeScriptNum b)) :: rest }
    | _ => .error .stackUnderflow
  | .opNot =>
    match st.stack with
    | a :: rest => .ok { st with stack := boolToBytes (decodeScriptNum a == 0) :: rest }
    | _ => .error .stackUnderflow
  | .opLShiftNum =>
    match st.stack with
    | bitsBytes :: numBytes :: rest =>
      let nbits := decodeScriptNum bitsBytes
      if nbits < 0 then .error .invalidBitShift
      else
        let v := decodeScriptNum numBytes
        .ok { st with stack := encodeScriptNum (v * ((2 ^ nbits.toNat : Nat) : Int)) :: rest }
    | _ => .error .stackUnderflow
  | .opRShiftNum =>
    match st.stack with
    | bitsBytes :: numBytes :: rest =>
      let nbits := decodeScriptNum bitsBytes
      if nbits < 0 then .error .invalidBitShift
      else
        let v := decodeScriptNum numBytes
        .ok { st with stack := encodeScriptNum (Int.fdiv v ((2 ^ nbits.toNat : Nat) : Int)) :: rest }
    | _ => .error .stackUnderflow
  | .opNum2Bin =>
    match st.stack with
    | sizeBytes :: valBytes :: rest =>
      let sz := decodeScriptNum sizeBytes
      if sz < 0 then .error .impossibleEncoding
      else
        match num2bin valBytes sz.toNat with
        | some out => .ok { st with stack := out :: rest }
        | none => .error .impossibleEncoding
    | _ => .error .stackUnderflow
  | .opBin2Num =>
    match st.stack with
    | a :: rest => .ok { st with stack := encodeScriptNum (decodeScriptNum a) :: rest }
    | _ => .error .stackUnderflow
  | .opSplit =>
    match st.stack with
    | posBytes :: data :: rest =>
      let pos := decodeScriptNum posBytes
      if pos < 0 || pos.toNat > data.length then .error .invalidSplitRange
      else
        let p := pos.toNat
        .ok { st with stack := data.drop p :: data.take p :: rest }
    | _ => .error .stackUnderflow
  | .opCat =>
    match st.stack with
    | x2 :: x1 :: rest => .ok { st with stack := (x1 ++ x2) :: rest }
    | _ => .error .stackUnderflow
  | .opAnd =>
    match st.stack with
    | b :: a :: rest =>
      match bitwiseZip (· &&& ·) a b with
      | some out => .ok { st with stack := out :: rest }
      | none => .error .invalidOperandSize
    | _ => .error .stackUnderflow
  | .opOr =>
    match st.stack with
    | b :: a :: rest =>
      match bitwiseZip (· ||| ·) a b with
      | some out => .ok { st with stack := out :: rest }
      | none => .error .invalidOperandSize
    | _ => .error .stackUnderflow
  | .opXor =>
    match st.stack with
    | b :: a :: rest =>
      match bitwiseZip (· ^^^ ·) a b with
      | some out => .ok { st with stack := out :: rest }
      | none => .error .invalidOperandSize
    | _ => .error .stackUnderflow
  | .opSha256 =>
    match st.stack with
    | a :: rest => .ok { st with stack := oracle.sha256Bytes a :: rest }
    | _ => .error .stackUnderflow
  | .opHash256 =>
    match st.stack with
    | a :: rest => .ok { st with stack := oracle.hash256Bytes a :: rest }
    | _ => .error .stackUnderflow
  | .opHash160 =>
    match st.stack with
    | a :: rest => .ok { st with stack := oracle.hash160Bytes a :: rest }
    | _ => .error .stackUnderflow
  | .opCheckSig =>
    match st.stack with
    | pk :: sig :: rest =>
      .ok { st with stack := boolToBytes (oracle.checkSigBytes sig pk) :: rest }
    | _ => .error .stackUnderflow
  | .opCheckSigVerify =>
    match st.stack with
    | pk :: sig :: rest =>
      if oracle.checkSigBytes sig pk then .ok { st with stack := rest }
      else .error .checkSigVerifyFailed
    | _ => .error .stackUnderflow
  | .opCheckDataSig =>
    match st.stack with
    | pk :: msg :: sig :: rest =>
      .ok { st with stack := boolToBytes (oracle.checkDataSigBytes sig msg pk) :: rest }
    | _ => .error .stackUnderflow
  | .opCheckDataSigVerify =>
    match st.stack with
    | pk :: msg :: sig :: rest =>
      if oracle.checkDataSigBytes sig msg pk then .ok { st with stack := rest }
      else .error .checkDataSigVerifyFailed
    | _ => .error .stackUnderflow
  | .opActiveBytecode =>
    .ok { st with stack := oracle.activeBytecode :: st.stack }
  | .opInputIndex =>
    .ok { st with stack := encodeScriptNum oracle.inputIndex :: st.stack }
  | .opUtxoBytecode =>
    match st.stack with
    | idxBytes :: rest =>
      let idx := decodeScriptNum idxBytes
      if idx < 0 then .error .invalidInputIndex
      else
        match oracle.utxoBytecode idx.toNat with
        | some spk => .ok { st with stack := spk :: rest }
        | none => .error .invalidInputIndex
    | _ => .error .stackUnderflow
  | .opDefine body =>
    match st.stack with
    | fnId :: rest =>
      if fnId.length > maxFnIdSize then .error .invalidFunctionId
      else
        match lookupFn st.fnTable fnId with
        | some _ => .error .functionOverwriteDisallowed
        | none => .ok { st with stack := rest, fnTable := (fnId, body) :: st.fnTable }
    | _ => .error .stackUnderflow
  | .opIf _ _ => .error .verifyFailed
  | .opBeginUntil _ => .error .verifyFailed
  | .opInvoke => .error .verifyFailed

/-! ## Structural Weight for Lexicographic Termination of `evalProgram` -/

mutual
  def opcodeWeight : Opcode → Nat
    | .opIf t e => 1 + programWeight t + programWeight e
    | .opBeginUntil b => 1 + programWeight b
    | _ => 1

  def programWeight : Program → Nat
    | [] => 0
    | op :: rest => 1 + opcodeWeight op + programWeight rest
end

-- Deterministic pure `BCH_2026_05` CashVM evaluator.
-- `fuel` bounds `OP_BEGIN..OP_UNTIL` iterations and `OP_INVOKE` call depth;
-- linear opcodes and `OP_IF/OP_ELSE/OP_ENDIF` do not consume `fuel`.
mutual
  /-- Deterministic pure `BCH_2026_05` CashVM program evaluator. -/
  def evalProgram (oracle : CryptoOracle) (fuel : Nat) (prog : Program) (st : VmState) :
      Except VmError VmState :=
    match prog with
    | [] => .ok st
    | op :: rest =>
      match evalOpcode oracle fuel op st with
      | .error e => .error e
      | .ok st' => evalProgram oracle fuel rest st'
  termination_by (fuel, programWeight prog)
  decreasing_by
    · exact Prod.Lex.right _ (by simp [programWeight]; omega)
    · exact Prod.Lex.right _ (by simp [programWeight]; omega)

  def evalOpcode (oracle : CryptoOracle) (fuel : Nat) (op : Opcode) (st : VmState) :
      Except VmError VmState :=
    match op with
    | .opIf thenBranch elseBranch =>
      if st.controlDepth ≥ maxControlDepth then
        .error .controlDepthExceeded
      else
        match st.stack with
        | [] => .error .stackUnderflow
        | cond :: rest =>
          let stIn := { st with stack := rest, controlDepth := st.controlDepth + 1 }
          let branch := if castToBool cond then thenBranch else elseBranch
          match evalProgram oracle fuel branch stIn with
          | .error e => .error e
          | .ok stOut => .ok { stOut with controlDepth := st.controlDepth }
    | .opBeginUntil body =>
      if st.controlDepth ≥ maxControlDepth then
        .error .controlDepthExceeded
      else
        match fuel with
        | 0 => .error .outOfFuel
        | fuel' + 1 =>
          let stIn := { st with controlDepth := st.controlDepth + 1 }
          match evalProgram oracle fuel' body stIn with
          | .error e => .error e
          | .ok stBody =>
            match stBody.stack with
            | [] => .error .stackUnderflow
            | cond :: rest =>
              let stAfter := { stBody with stack := rest, controlDepth := st.controlDepth }
              if castToBool cond then
                .ok stAfter
              else
                evalOpcode oracle fuel' (.opBeginUntil body) stAfter
    | .opInvoke =>
      if st.controlDepth ≥ maxControlDepth then
        .error .controlDepthExceeded
      else
        match fuel with
        | 0 => .error .outOfFuel
        | fuel' + 1 =>
          match st.stack with
          | [] => .error .stackUnderflow
          | fnId :: rest =>
            if fnId.length > maxFnIdSize then
              .error .invalidFunctionId
            else
              match lookupFn st.fnTable fnId with
              | none => .error .undefinedFunction
              | some fnBody =>
                let stIn := { st with stack := rest, controlDepth := st.controlDepth + 1 }
                match evalProgram oracle fuel' fnBody stIn with
                | .error e => .error e
                | .ok stOut => .ok { stOut with controlDepth := st.controlDepth }
    | other => evalSimple oracle other st
  termination_by (fuel, opcodeWeight op)
  decreasing_by
    · exact Prod.Lex.right _ (by split <;> simp [opcodeWeight] <;> omega)
    · exact Prod.Lex.left _ _ (Nat.lt_succ_self fuel')
    · exact Prod.Lex.left _ _ (Nat.lt_succ_self fuel')
    · exact Prod.Lex.left _ _ (Nat.lt_succ_self fuel')
end

/-! ## Core Compositional Lemmas -/

@[simp] theorem evalProgram_nil (oracle : CryptoOracle) (fuel : Nat) (st : VmState) :
    evalProgram oracle fuel [] st = .ok st := by
  rw [evalProgram]

theorem evalProgram_cons (oracle : CryptoOracle) (fuel : Nat)
    (op : Opcode) (rest : Program) (st : VmState) :
    evalProgram oracle fuel (op :: rest) st =
      match evalOpcode oracle fuel op st with
      | .error e => .error e
      | .ok st' => evalProgram oracle fuel rest st' := by
  rw [evalProgram]

theorem evalProgram_append (oracle : CryptoOracle) (fuel : Nat)
    (p1 p2 : Program) (st : VmState) :
    evalProgram oracle fuel (p1 ++ p2) st =
      match evalProgram oracle fuel p1 st with
      | .error e => .error e
      | .ok st' => evalProgram oracle fuel p2 st' := by
  induction p1 generalizing st with
  | nil => simp [evalProgram_nil]
  | cons op rest ih =>
    rw [List.cons_append, evalProgram_cons, evalProgram_cons]
    cases evalOpcode oracle fuel op st with
    | error e => rfl
    | ok st' => exact ih st'

/-- A CashVM script execution succeeds cleanly iff it terminates without error,
leaves a single element on top of the stack (CLEANSTACK), and that element is truthy. -/
def scriptSucceeds (oracle : CryptoOracle) (fuel : Nat) (prog : Program) (st : VmState) : Prop :=
  ∃ st' top, evalProgram oracle fuel prog st = .ok st' ∧ st'.stack = [top] ∧ castToBool top = true

end CashVM
