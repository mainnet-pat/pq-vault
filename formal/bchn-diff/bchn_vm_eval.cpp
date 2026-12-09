// BCHN C++ May 2026 (Upgrade 12) Differential Script Oracle for PQVault
// Links directly against fresh Bitcoin Cash Node master static libraries
// (libbitcoinconsensus, libscript, libcommon, libutil, libsecp256k1, libcrypto, libunivalue).
//
// Usage:
//   bchn_vm_eval               # reads NDJSON lines from stdin, emits NDJSON lines to stdout
//   bchn_vm_eval <path.json>   # reads NDJSON lines or a JSON array from file, emits NDJSON to stdout
//
// Input JSON object per vector:
//   {
//     "id": "vec-1",
//     "txHex": "...",
//     "inputIndex": 0,
//     "sourceOutputs": [
//       {
//         "valueSat": "50000",
//         "lockingScriptHex": "...",
//         "token": {
//           "category": "<64-hex display order>",
//           "amount": "0",
//           "nft": { "capability": "none"|"mutable"|"minting", "commitment": "<hex>" }
//         }
//       }
//     ]
//   }

#include <amount.h>
#include <core_io.h>
#include <crypto/sha256.h>
#include <policy/policy.h>
#include <primitives/token.h>
#include <primitives/transaction.h>
#include <psbt.h>
#include <pubkey.h>
#include <script/interpreter.h>
#include <script/script.h>
#include <script/script_error.h>
#include <script/script_execution_context.h>
#include <script/script_flags.h>
#include <script/script_metrics.h>
#include <script/vm_limits.h>
#include <univalue.h>
#include <util/strencodings.h>

#include <cstdint>
#include <fstream>
#include <iostream>
#include <sstream>
#include <stdexcept>
#include <string>
#include <vector>

namespace {

// Exact BCHN block consensus script verification flags for May 2026 (Upgrade 12),
// matching GetNextBlockScriptFlags() in src/validation.cpp with all upgrades through Upgrade 12 enabled.
static constexpr uint32_t BCH_2026_CONSENSUS_FLAGS =
    MANDATORY_SCRIPT_VERIFY_FLAGS |
    SCRIPT_VERIFY_DERSIG |
    SCRIPT_VERIFY_CHECKLOCKTIMEVERIFY |
    SCRIPT_VERIFY_CHECKSEQUENCEVERIFY |
    SCRIPT_VERIFY_SIGPUSHONLY |
    SCRIPT_VERIFY_CLEANSTACK |
    SCRIPT_ENABLE_P2SH_32 |
    SCRIPT_ENABLE_TOKENS |
    SCRIPT_ENABLE_MAY2025 |
    SCRIPT_ENABLE_MAY2026;

// Exact BCHN mempool standard script verification flags for May 2026 (Upgrade 12),
// matching GetMemPoolScriptFlags(..., fRequireStandard = true) in src/validation.cpp.
static constexpr uint32_t BCH_2026_STANDARD_FLAGS =
    BCH_2026_CONSENSUS_FLAGS |
    STANDARD_SCRIPT_VERIFY_FLAGS |
    SCRIPT_VM_LIMITS_STANDARD;

int64_t ParseInt64Flexible(const UniValue &val, const char *fieldName) {
    if (val.isNum()) {
        return val.get_int64();
    }
    if (val.isStr()) {
        const UniValue asNum{UniValue::VNUM, val.get_str()};
        return asNum.get_int64();
    }
    throw std::runtime_error(std::string("Expected integer or numeric string for ") + fieldName);
}

UniValue::Object MakeErrorResult(const std::string &id, const std::string &errMsg, size_t scriptSigBytes = 0) {
    UniValue::Object out;
    out.reserve(15);
    out.emplace_back("id", id);
    out.emplace_back("consensusValid", false);
    out.emplace_back("consensusError", errMsg);
    out.emplace_back("standardValid", false);
    out.emplace_back("standardError", errMsg);
    out.emplace_back("opCost", int64_t{0});
    out.emplace_back("standardOpCost", int64_t{0});
    out.emplace_back("consensusOpCost", int64_t{0});
    out.emplace_back("baseOpCost", int64_t{0});
    out.emplace_back("hashIters", int64_t{0});
    out.emplace_back("sigChecks", int64_t{0});
    out.emplace_back("scriptSigBytes", static_cast<int64_t>(scriptSigBytes));
    out.emplace_back("opCostLimit", may2025::detail::GetInputOpCostLimit(scriptSigBytes));
    out.emplace_back("standardHashItersLimit", may2025::detail::GetInputHashItersLimit(true, scriptSigBytes));
    out.emplace_back("consensusHashItersLimit", may2025::detail::GetInputHashItersLimit(false, scriptSigBytes));
    return out;
}

UniValue::Object EvaluateVector(const UniValue &vecVal) {
    if (!vecVal.isObject()) {
        return MakeErrorResult("<invalid>", "VECTOR_NOT_OBJECT");
    }
    const UniValue::Object &obj = vecVal.get_obj();

    std::string id = "<unnamed>";
    if (const UniValue *idVal = obj.locate("id"); idVal && idVal->isStr()) {
        id = idVal->get_str();
    }

    try {
        const UniValue *txHexVal = obj.locate("txHex");
        if (!txHexVal || !txHexVal->isStr()) {
            return MakeErrorResult(id, "MISSING_TX_HEX");
        }
        const std::string &txHex = txHexVal->get_str();

        CMutableTransaction mtx;
        if (!DecodeHexTx(mtx, txHex)) {
            return MakeErrorResult(id, "TX_DECODE_ERROR");
        }
        const CTransaction tx(mtx);

        int64_t inputIndexSigned = 0;
        if (const UniValue *idxVal = obj.locate("inputIndex")) {
            inputIndexSigned = ParseInt64Flexible(*idxVal, "inputIndex");
        }
        if (inputIndexSigned < 0 || static_cast<size_t>(inputIndexSigned) >= tx.vin.size()) {
            return MakeErrorResult(id, "INVALID_INPUT_INDEX");
        }
        const unsigned inputIndex = static_cast<unsigned>(inputIndexSigned);
        const size_t scriptSigBytes = tx.vin[inputIndex].scriptSig.size();

        const UniValue *srcArrVal = obj.locate("sourceOutputs");
        if (!srcArrVal || !srcArrVal->isArray()) {
            return MakeErrorResult(id, "MISSING_SOURCE_OUTPUTS", scriptSigBytes);
        }
        const UniValue::Array &srcArr = srcArrVal->get_array();
        if (srcArr.size() != tx.vin.size()) {
            return MakeErrorResult(id, "SOURCE_OUTPUT_COUNT_MISMATCH", scriptSigBytes);
        }

        std::vector<PSBTInput> psbtInputs;
        psbtInputs.resize(srcArr.size());

        for (size_t i = 0; i < srcArr.size(); ++i) {
            if (!srcArr[i].isObject()) {
                return MakeErrorResult(id, "SOURCE_OUTPUT_NOT_OBJECT", scriptSigBytes);
            }
            const UniValue::Object &soObj = srcArr[i].get_obj();

            const UniValue *valSatVal = soObj.locate("valueSat");
            if (!valSatVal) {
                return MakeErrorResult(id, "MISSING_VALUE_SAT", scriptSigBytes);
            }
            const int64_t valueSat = ParseInt64Flexible(*valSatVal, "valueSat");
            if (valueSat < 0) {
                return MakeErrorResult(id, "NEGATIVE_VALUE_SAT", scriptSigBytes);
            }

            const UniValue *spkVal = soObj.locate("lockingScriptHex");
            if (!spkVal || !spkVal->isStr()) {
                return MakeErrorResult(id, "MISSING_LOCKING_SCRIPT_HEX", scriptSigBytes);
            }
            const std::string &spkHex = spkVal->get_str();
            if (!spkHex.empty() && !IsHex(spkHex)) {
                return MakeErrorResult(id, "INVALID_LOCKING_SCRIPT_HEX", scriptSigBytes);
            }
            const std::vector<uint8_t> spkBytes = ParseHex(spkHex);
            const CScript spk(spkBytes.begin(), spkBytes.end());

            token::OutputDataPtr tokenPtr;
            if (const UniValue *tokVal = soObj.locate("token"); tokVal && !tokVal->isNull()) {
                token::OutputData td = DecodeTokenDataUV(*tokVal);
                tokenPtr.emplace(std::move(td));
            }

            psbtInputs[i].utxo = CTxOut(Amount(valueSat * SATOSHI), spk, std::move(tokenPtr));
        }

        const auto contexts = ScriptExecutionContext::createForAllInputs(tx, psbtInputs);
        const ScriptExecutionContext &ctx = contexts.at(inputIndex);
        const PrecomputedTransactionData txdata(ctx);
        const TransactionSignatureChecker checker(ctx, txdata);

        // (a) Evaluate under May 2026 Consensus flags
        ScriptExecutionMetrics consMetrics;
        ScriptError consErr = ScriptError::OK;
        const bool consOk = VerifyScript(
            ctx.scriptSig(),
            ctx.coinScriptPubKey(),
            BCH_2026_CONSENSUS_FLAGS,
            checker,
            consMetrics,
            &consErr);

        // (b) Evaluate under May 2026 Standard flags
        ScriptExecutionMetrics stdMetrics;
        ScriptError stdErr = ScriptError::OK;
        const bool stdOk = VerifyScript(
            ctx.scriptSig(),
            ctx.coinScriptPubKey(),
            BCH_2026_STANDARD_FLAGS,
            checker,
            stdMetrics,
            &stdErr);

        // Select completed metrics (VerifyScript only copies metricsOut on success).
        const int64_t stdOpCost = stdOk
            ? stdMetrics.GetCompositeOpCost(BCH_2026_STANDARD_FLAGS)
            : (consOk ? consMetrics.GetCompositeOpCost(BCH_2026_STANDARD_FLAGS) : 0);
        const int64_t consOpCost = consOk
            ? consMetrics.GetCompositeOpCost(BCH_2026_CONSENSUS_FLAGS)
            : 0;
        const int64_t baseOpCost = stdOk
            ? stdMetrics.GetBaseOpCost()
            : (consOk ? consMetrics.GetBaseOpCost() : 0);
        const int64_t hashIters = stdOk
            ? stdMetrics.GetHashDigestIterations()
            : (consOk ? consMetrics.GetHashDigestIterations() : 0);
        const int64_t sigChecks = stdOk
            ? stdMetrics.GetSigChecks()
            : (consOk ? consMetrics.GetSigChecks() : 0);
        const int64_t opCost = stdOk ? stdOpCost : consOpCost;

        UniValue::Object out;
        out.reserve(15);
        out.emplace_back("id", id);
        out.emplace_back("consensusValid", consOk);
        out.emplace_back("consensusError", consOk ? UniValue{} : UniValue{ScriptErrorString(consErr)});
        out.emplace_back("standardValid", stdOk);
        out.emplace_back("standardError", stdOk ? UniValue{} : UniValue{ScriptErrorString(stdErr)});
        out.emplace_back("opCost", opCost);
        out.emplace_back("standardOpCost", stdOpCost);
        out.emplace_back("consensusOpCost", consOpCost);
        out.emplace_back("baseOpCost", baseOpCost);
        out.emplace_back("hashIters", hashIters);
        out.emplace_back("sigChecks", sigChecks);
        out.emplace_back("scriptSigBytes", static_cast<int64_t>(scriptSigBytes));
        out.emplace_back("opCostLimit", may2025::detail::GetInputOpCostLimit(scriptSigBytes));
        out.emplace_back("standardHashItersLimit", may2025::detail::GetInputHashItersLimit(true, scriptSigBytes));
        out.emplace_back("consensusHashItersLimit", may2025::detail::GetInputHashItersLimit(false, scriptSigBytes));
        return out;
    } catch (const std::exception &e) {
        return MakeErrorResult(id, std::string("EXCEPTION: ") + e.what());
    }
}

void ProcessLine(const std::string &line) {
    const size_t firstNonWs = line.find_first_not_of(" \t\r\n");
    if (firstNonWs == std::string::npos) {
        return;
    }
    UniValue uv;
    if (!uv.read(line)) {
        std::cout << UniValue::stringify(MakeErrorResult("<parse-error>", "JSON_PARSE_ERROR")) << '\n';
        return;
    }
    if (uv.isArray()) {
        for (const auto &item : uv.get_array()) {
            std::cout << UniValue::stringify(EvaluateVector(item)) << '\n';
        }
    } else {
        std::cout << UniValue::stringify(EvaluateVector(uv)) << '\n';
    }
}

} // namespace

int main(int argc, char **argv) {
    std::ios::sync_with_stdio(false);
    std::cin.tie(nullptr);

    // Initialize secp256k1 verification context & hardware SHA256 acceleration once.
    ECCVerifyHandle eccHandle;
    SHA256AutoDetect();

    if (argc >= 2 && std::string(argv[1]) == "--flags") {
        UniValue::Object info;
        info.emplace_back("consensusFlags", static_cast<int64_t>(BCH_2026_CONSENSUS_FLAGS));
        info.emplace_back("standardFlags", static_cast<int64_t>(BCH_2026_STANDARD_FLAGS));
        std::cout << UniValue::stringify(info) << '\n';
        return 0;
    }

    if (argc >= 2 && std::string(argv[1]) != "-") {
        std::ifstream ifs(argv[1]);
        if (!ifs) {
            std::cerr << "Failed to open input file: " << argv[1] << '\n';
            return 2;
        }
        std::ostringstream ss;
        ss << ifs.rdbuf();
        const std::string content = ss.str();
        const size_t firstNonWs = content.find_first_not_of(" \t\r\n");
        if (firstNonWs != std::string::npos && content[firstNonWs] == '[') {
            UniValue arr;
            if (!arr.read(content) || !arr.isArray()) {
                std::cerr << "Failed to parse JSON array from file: " << argv[1] << '\n';
                return 3;
            }
            for (const auto &item : arr.get_array()) {
                std::cout << UniValue::stringify(EvaluateVector(item)) << '\n';
            }
            return 0;
        }
        std::istringstream lines(content);
        std::string line;
        while (std::getline(lines, line)) {
            ProcessLine(line);
        }
        return 0;
    }

    std::string line;
    while (std::getline(std::cin, line)) {
        ProcessLine(line);
    }
    return 0;
}
