// NV2A vertex program decode + CPU execution. EV-0055.
#include "runtime/hle/nv2a_vs.h"

#include <cmath>
#include <cstdio>
#include <cstdlib>
#include <cstring>

#include "runtime/guest_memory.h"

namespace nv2a_vs {
namespace {

constexpr uint32_t kOutputPos = 0;
constexpr uint32_t kOutputDiffuse = 3;
constexpr uint32_t kOutputSpecular = 4;
constexpr uint32_t kOutputFog = 5;
constexpr uint32_t kOutputPointSize = 6;
constexpr uint32_t kOutputTex0 = 9;

constexpr uint32_t kOutputCount = 13;
constexpr uint32_t kTempCount = 12;

enum : uint32_t {
  kTypeNone = 0,
  kTypeTemp = 1,
  kTypeInput = 2,
  kTypeContext = 3,
};

enum : uint32_t {
  kOutNone = 0,
  kOutTemp = 1,
  kOutOutput = 3,
  kOutContext = 4,
  kOutAddress = 5,
};

enum : uint32_t {
  kOpNop = 0,
  kOpMov,
  kOpMul,
  kOpAdd,
  kOpMad,
  kOpDp3,
  kOpDph,
  kOpDp4,
  kOpDst,
  kOpMin,
  kOpMax,
  kOpSlt,
  kOpSge,
  kOpArl,
  kOpRcp,
  kOpRcc,
  kOpRsq,
  kOpExp,
  kOpLog,
  kOpLit,
};

inline uint32_t Bits(uint32_t value, uint32_t offset, uint32_t count) {
  return (value >> offset) & ((1u << count) - 1u);
}

void DecodeInput(Input* input, uint32_t type, uint32_t index, uint32_t swizzle_x,
                 uint32_t swizzle_y, uint32_t swizzle_z, uint32_t swizzle_w, bool negate,
                 bool relative) {
  input->type = type;
  input->index = index;
  input->swizzle[0] = swizzle_x;
  input->swizzle[1] = swizzle_y;
  input->swizzle[2] = swizzle_z;
  input->swizzle[3] = swizzle_w;
  input->negate = negate;
  input->relative = relative;
}

void DecodeStep(Step* step, const uint32_t* code) {
  const uint32_t d1 = code[1];
  const uint32_t d2 = code[2];
  const uint32_t d3 = code[3];

  std::memset(step, 0, sizeof(*step));
  step->mac_op = Bits(d1, 21, 4);
  // ILU (scalar) opcodes are 0..7: NOP, MOV, RCP, RCC, RSQ, EXP, LOG, LIT
  // (xboxdevwiki NV2A/Vertex_Shader). The MAC enum above is a different table,
  // so translate instead of sharing values 2..7.
  static const uint32_t kIluOps[8] = {kOpNop, kOpMov, kOpRcp, kOpRcc,
                                      kOpRsq, kOpExp, kOpLog, kOpLit};
  step->ilu_op = kIluOps[Bits(d1, 25, 3)];

  const uint32_t context_reg = Bits(d1, 13, 8);
  const bool address_relative = Bits(d3, 1, 1) != 0;

  const uint32_t a_type = Bits(d2, 26, 2);
  const uint32_t b_type = Bits(d2, 11, 2);
  const uint32_t c_type = Bits(d3, 28, 2);
  // C temp register: the high two bits live in d2[1:0], the low two in d3[31:30]
  // (nv2a_vsh_disassembler.c parse_c_temp_reg).
  const uint32_t c_temp = (Bits(d2, 0, 2) << 2) | Bits(d3, 30, 2);

  // EV-0174: register/input operands take their index from the per-operand
  // field - A at d2[31:28], B at d2[16:13], C split across d2[1:0]/d3[31:30]
  // (xvs.cpp decode_operand in bf2mc-recomp-OLD). Constant operands instead
  // share the d1[20:13] context field. Reading one shared v_reg for all three
  // inputs collapsed every multi-attribute world shader onto a single vertex
  // attribute and exploded the world bboxes to ~1e6 px.
  const uint32_t a_index = a_type == kTypeContext ? context_reg : Bits(d2, 28, 4);
  const uint32_t b_index = b_type == kTypeContext ? context_reg : Bits(d2, 13, 4);
  const uint32_t c_index = c_type == kTypeContext ? context_reg : c_temp;

  DecodeInput(&step->a, a_type, a_index, Bits(d1, 6, 2), Bits(d1, 4, 2), Bits(d1, 2, 2),
              Bits(d1, 0, 2), Bits(d1, 8, 1) != 0,
              a_type == kTypeContext && address_relative);
  DecodeInput(&step->b, b_type, b_index, Bits(d2, 23, 2), Bits(d2, 21, 2), Bits(d2, 19, 2),
              Bits(d2, 17, 2), Bits(d2, 25, 1) != 0,
              b_type == kTypeContext && address_relative);
  DecodeInput(&step->c, c_type, c_index, Bits(d2, 8, 2), Bits(d2, 6, 2), Bits(d2, 4, 2),
              Bits(d2, 2, 2), Bits(d2, 10, 1) != 0,
              c_type == kTypeContext && address_relative);

  // Outputs: temp writes are paired with the MAC/ILU slot; the output-register
  // write (oPos/oD0/oTn/...) is appended after it.
  const uint32_t mac_mask = Bits(d3, 24, 4);
  const uint32_t ilu_mask = Bits(d3, 16, 4);
  const uint32_t out_mask = Bits(d3, 12, 4);
  const uint32_t out_temp = Bits(d3, 20, 4);
  const bool out_is_ilu = Bits(d3, 2, 1) != 0;
  const bool out_is_output = Bits(d3, 11, 1) != 0;
  const uint32_t out_index = Bits(d3, 3, 8) & 0xFu;  // xvs.cpp: output_address is 4 bits

  // xvs.cpp: a paired instruction whose output takes the MAC result still lets
  // the ILU own R1, so the MAC's temp write to R1 is suppressed only then.
  if (mac_mask != 0 && !(out_temp == 1 && step->ilu_op != kOpNop && !out_is_ilu)) {
    step->mac_out[0].type = kOutTemp;
    step->mac_out[0].index = out_temp;
    step->mac_out[0].mask = mac_mask;
  }
  if (ilu_mask != 0) {
    step->ilu_out[0].type = kOutTemp;
    step->ilu_out[0].index = step->mac_op != kOpNop ? 1 : out_temp;
    step->ilu_out[0].mask = ilu_mask;
  }
  if (out_mask != 0) {
    Output* list = out_is_ilu ? step->ilu_out : step->mac_out;
    uint32_t slot = list[0].type != kOutNone ? 1u : 0u;
    list[slot].type = out_is_output ? kOutOutput : kOutContext;
    list[slot].index = out_index;
    list[slot].mask = out_mask;
  }
  if (step->mac_op == kOpArl) {
    step->mac_out[0].type = kOutAddress;
    step->mac_out[0].index = 0;
    step->mac_out[0].mask = 8;  // X
  }
}

struct Machine {
  float input[16][4];
  float output[kOutputCount][4];
  float temp[kTempCount][4];
  float address[4];
};

void Fetch(const Machine& machine, const Input& input, const float* constants, float* out) {
  const float* source = nullptr;
  static const float kZero[4] = {0.0f, 0.0f, 0.0f, 0.0f};
  switch (input.type) {
    case kTypeTemp:
      source = input.index == 12 ? machine.output[kOutputPos]
                                 : (input.index < kTempCount ? machine.temp[input.index] : kZero);
      break;
    case kTypeInput:
      source = input.index < 16 ? machine.input[input.index] : kZero;
      break;
    case kTypeContext: {
      int64_t index = input.index;
      if (input.relative) {
        index += static_cast<int64_t>(machine.address[0]);
      }
      if (index < 0 || index >= static_cast<int64_t>(kConstantCount)) {
        source = kZero;
      } else {
        source = constants + index * 4;
      }
      break;
    }
    default:
      source = kZero;
      break;
  }
  for (uint32_t c = 0; c < 4; ++c) {
    out[c] = input.negate ? -source[input.swizzle[c]] : source[input.swizzle[c]];
  }
}

float FixInf(float value) {
  if (!std::isinf(value)) {
    return value;
  }
  uint32_t bits = 0;
  std::memcpy(&bits, &value, sizeof(bits));
  bits = (bits & 0xFF000000u) + 0x7FFFFFu;
  float fixed = 0.0f;
  std::memcpy(&fixed, &bits, sizeof(fixed));
  return fixed;
}

float FixInfMul(float a, float b) {
  const float product = a * b;
  if (!std::isinf(product) || std::isinf(a) || std::isinf(b)) {
    return product;
  }
  return FixInf(product);
}

float LessThan(float a, float b) {
  if (a < b) {
    return 1.0f;
  }
  uint32_t a_bits = 0;
  uint32_t b_bits = 0;
  std::memcpy(&a_bits, &a, sizeof(a_bits));
  std::memcpy(&b_bits, &b, sizeof(b_bits));
  return (a_bits == 0x80000000u && b_bits == 0) ? 1.0f : 0.0f;
}

void MacOperation(uint32_t op, const float* a, const float* b, const float* c, float* out) {
  switch (op) {
    case kOpMov:
      std::memcpy(out, a, 4 * sizeof(float));
      break;
    case kOpMul:
      for (uint32_t i = 0; i < 4; ++i) out[i] = FixInfMul(a[i], b[i]);
      break;
    case kOpAdd:
      for (uint32_t i = 0; i < 4; ++i) out[i] = a[i] + c[i];
      break;
    case kOpMad:
      for (uint32_t i = 0; i < 4; ++i) out[i] = FixInfMul(a[i], b[i]) + c[i];
      break;
    case kOpDp3: {
      const float r = FixInf(FixInfMul(a[0], b[0]) + FixInfMul(a[1], b[1]) +
                             FixInfMul(a[2], b[2]));
      out[0] = out[1] = out[2] = out[3] = r;
      break;
    }
    case kOpDph: {
      const float r = FixInf(FixInfMul(a[0], b[0]) + FixInfMul(a[1], b[1]) +
                             FixInfMul(a[2], b[2]) + b[3]);
      out[0] = out[1] = out[2] = out[3] = r;
      break;
    }
    case kOpDp4: {
      const float r = FixInf(FixInfMul(a[0], b[0]) + FixInfMul(a[1], b[1]) +
                             FixInfMul(a[2], b[2]) + FixInfMul(a[3], b[3]));
      out[0] = out[1] = out[2] = out[3] = r;
      break;
    }
    case kOpDst:
      out[0] = 1.0f;
      out[1] = FixInfMul(a[1], b[1]);
      out[2] = a[2];
      out[3] = b[3];
      break;
    case kOpMin:
      for (uint32_t i = 0; i < 4; ++i) out[i] = a[i] < b[i] ? a[i] : b[i];
      break;
    case kOpMax:
      for (uint32_t i = 0; i < 4; ++i) out[i] = a[i] > b[i] ? a[i] : b[i];
      break;
    case kOpSlt:
      for (uint32_t i = 0; i < 4; ++i) out[i] = LessThan(a[i], b[i]);
      break;
    case kOpSge:
      for (uint32_t i = 0; i < 4; ++i) out[i] = 1.0f - LessThan(a[i], b[i]);
      break;
    case kOpArl: {
      const float value = std::floor(a[0] + 0.001f);
      out[0] = out[1] = out[2] = out[3] = value;
      break;
    }
    default:
      std::memset(out, 0, 4 * sizeof(float));
      break;
  }
}

void IluOperation(uint32_t op, const float* c, float* out) {
  switch (op) {
    case kOpMov:
      std::memcpy(out, c, 4 * sizeof(float));
      break;
    case kOpRcp: {
      const float in = c[0];
      float result;
      if (in == 1.0f) {
        result = 1.0f;
      } else if (in == 0.0f) {
        result = std::signbit(in) ? -INFINITY : INFINITY;
      } else {
        result = 1.0f / in;
      }
      out[0] = out[1] = out[2] = out[3] = result;
      break;
    }
    case kOpRcc: {
      const float in = c[0];
      float result;
      if (in == 1.0f) {
        result = 1.0f;
      } else {
        result = 1.0f / in;
        if (result > 0.0f) {
          if (result < 5.42101e-020f) {
            result = 5.42101e-020f;
          } else if (result > 1.884467e+019f) {
            result = 1.8446743e+19f;
          }
        } else if (result < -1.884467e+019f) {
          result = -1.8446743e+19f;
        } else if (result > -5.42101e-020f) {
          result = -5.42101e-020f;
        }
      }
      out[0] = out[1] = out[2] = out[3] = result;
      break;
    }
    case kOpRsq: {
      const float in = std::fabs(c[0]);
      float result;
      if (in == 1.0f) {
        result = 1.0f;
      } else if (in == 0.0f) {
        result = INFINITY;
      } else {
        result = 1.0f / std::sqrt(in);
      }
      out[0] = out[1] = out[2] = out[3] = result;
      break;
    }
    case kOpExp: {
      const float whole = std::floor(c[0]);
      out[0] = std::pow(2.0f, whole);
      out[1] = c[0] - whole;
      out[2] = std::pow(2.0f, c[0]);
      out[3] = 1.0f;
      break;
    }
    case kOpLog: {
      const float value = std::fabs(c[0]);
      if (value == 0.0f) {
        out[0] = -INFINITY;
        out[1] = 1.0f;
        out[2] = -INFINITY;
      } else if (std::isinf(value)) {
        out[0] = INFINITY;
        out[1] = 1.0f;
        out[2] = INFINITY;
      } else {
        uint32_t bits = 0;
        std::memcpy(&bits, &value, sizeof(bits));
        const int32_t exponent = static_cast<int32_t>((bits >> 23) & 0xFFu) - 127;
        const uint32_t mantissa = (bits & 0x7FFFFFu) | 0x3F800000u;
        out[0] = static_cast<float>(exponent);
        std::memcpy(&out[1], &mantissa, sizeof(float));
        out[2] = std::log2(value);
      }
      out[3] = 1.0f;
      break;
    }
    case kOpLit: {
      constexpr float kMax = 127.9961f;
      out[0] = 1.0f;
      out[1] = 0.0f;
      out[2] = 0.0f;
      out[3] = 1.0f;
      const float power = c[3] < -kMax ? -kMax : (c[3] > kMax ? kMax : c[3]);
      if (c[0] > 0.0f) {
        out[1] = c[0];
        if (c[1] > 0.0f) {
          out[2] = std::pow(c[1], power);
        }
      }
      break;
    }
    default:
      std::memset(out, 0, 4 * sizeof(float));
      break;
  }
}

void WriteOutput(Machine& machine, const Output& output, const float* result) {
  if (output.type == kOutNone || output.mask == 0) {
    return;
  }
  float* target = nullptr;
  switch (output.type) {
    case kOutTemp:
      if (output.index < kTempCount) {
        target = machine.temp[output.index];
      } else if (output.index == 12) {
        target = machine.output[kOutputPos];
      }
      break;
    case kOutOutput:
      if (output.index < kOutputCount) {
        target = machine.output[output.index];
      }
      break;
    case kOutAddress:
      target = machine.address;
      break;
    default:
      return;  // Context writes are not needed for drawing.
  }
  if (target == nullptr) {
    return;
  }
  if (output.mask & 1) target[3] = result[3];
  if (output.mask & 2) target[2] = result[2];
  if (output.mask & 4) target[1] = result[1];
  if (output.mask & 8) target[0] = result[0];
  if (output.type == kOutOutput && output.index == kOutputFog && (output.mask & 8) == 0) {
    if (output.mask & 4) {
      target[0] = result[1];
    } else if (output.mask & 2) {
      target[0] = result[2];
    } else if (output.mask & 1) {
      target[0] = result[3];
    }
  }
}

void FetchVertexInputs(Machine& machine, const Program& program,
                       const uint8_t* const* streams) {
  static const uint32_t kElementSize[16] = {1, 2, 4, 0, 1, 2, 4, 0, 0, 1, 2, 3, 4, 0, 0, 3};
  for (uint32_t r = 0; r < 16; ++r) {
    for (uint32_t c = 0; c < 4; ++c) {
      machine.input[r][c] = c == 3 ? 1.0f : 0.0f;
    }
    const uint32_t type = program.decl_type[r];
    if (type == 0) {
      continue;
    }
    // EV-0175: attributes live on their declared stream; a stream the draw
    // never bound leaves the input at the (0,0,0,1) default.
    const uint32_t stream = program.decl_stream[r];
    if (stream >= 16 || streams[stream] == nullptr) {
      continue;
    }
    const uint8_t* vertex = streams[stream];
    const uint32_t components = type >> 4;
    const uint32_t element = kElementSize[type & 0xF];
    if (components == 0 || element == 0 || components > 4) {
      continue;
    }
    const uint8_t* source = vertex + program.decl_offset[r];
    if (type == 0x40) {  // D3DCOLOR: one dword, bytes B,G,R,A.
      uint32_t color = 0;
      std::memcpy(&color, source, sizeof(color));
      machine.input[r][0] = static_cast<float>((color >> 16) & 0xFFu) / 255.0f;
      machine.input[r][1] = static_cast<float>((color >> 8) & 0xFFu) / 255.0f;
      machine.input[r][2] = static_cast<float>(color & 0xFFu) / 255.0f;
      machine.input[r][3] = static_cast<float>((color >> 24) & 0xFFu) / 255.0f;
      continue;
    }
    // EV-0153 (HYPOTHESIS, verify via world bbox): the low nibble is the
    // driver element class. Class 2 = float32, class 1 = signed normalized
    // short (xemu NV097 S1: value/32767 clamped to >= -1), class 4 = unsigned
    // normalized byte (xemu UB_D3D: value/255). Raw mission shorts produced
    // ~1e12 clip coordinates before normalization.
    const uint32_t element_class = type & 0xF;
    for (uint32_t c = 0; c < components; ++c) {
      const uint8_t* element_ptr = source + c * element;
      if (element == 4) {
        float value = 0.0f;
        std::memcpy(&value, element_ptr, sizeof(value));
        machine.input[r][c] = value;
      } else if (element == 2) {
        int16_t value = 0;
        std::memcpy(&value, element_ptr, sizeof(value));
        const float normalized = static_cast<float>(value) / 32767.0f;
        machine.input[r][c] = element_class == 1
                                  ? (normalized < -1.0f ? -1.0f : normalized)
                                  : static_cast<float>(value);
      } else if (element_class == 4) {
        machine.input[r][c] = static_cast<float>(*element_ptr) / 255.0f;
      } else {
        machine.input[r][c] = static_cast<float>(*element_ptr);
      }
    }
  }
}

}  // namespace

void dump(const Program& program, void (*log)(const char* text)) {
  char line[256];
  for (uint32_t i = 0; i < program.instruction_count; ++i) {
    const Step& s = program.steps[i];
    const char* atype = s.a.type == kTypeInput ? "v" : s.a.type == kTypeTemp ? "r" : s.a.type == kTypeContext ? "c" : "-";
    const char* btype = s.b.type == kTypeInput ? "v" : s.b.type == kTypeTemp ? "r" : s.b.type == kTypeContext ? "c" : "-";
    const char* ctype = s.c.type == kTypeInput ? "v" : s.c.type == kTypeTemp ? "r" : s.c.type == kTypeContext ? "c" : "-";
    std::snprintf(line, sizeof(line),
                  "[vsdec] %u mac=%u ilu=%u a=%s%u.%u%u%u%u%s b=%s%u.%u%u%u%u%s "
                  "c=%s%u.%u%u%u%u%s out=%u/%u/%u mask=%X/%X/%X",
                  i, s.mac_op, s.ilu_op, atype, s.a.index, s.a.swizzle[0], s.a.swizzle[1],
                  s.a.swizzle[2], s.a.swizzle[3], s.a.negate ? "-" : "",
                  btype, s.b.index, s.b.swizzle[0], s.b.swizzle[1], s.b.swizzle[2],
                  s.b.swizzle[3], s.b.negate ? "-" : "",
                  ctype, s.c.index, s.c.swizzle[0], s.c.swizzle[1], s.c.swizzle[2],
                  s.c.swizzle[3], s.c.negate ? "-" : "",
                  s.mac_out[0].type, s.mac_out[0].index, s.mac_out[1].index,
                  s.mac_out[0].mask, s.mac_out[1].mask, s.ilu_out[0].mask);
    log(line);
    std::snprintf(line, sizeof(line),
                  "[vsdec] %u dst mac1=t%u/i%u/m%X ilu=t%u/i%u/m%X ilu1=t%u/i%u/m%X", i,
                  s.mac_out[1].type, s.mac_out[1].index, s.mac_out[1].mask,
                  s.ilu_out[0].type, s.ilu_out[0].index, s.ilu_out[0].mask,
                  s.ilu_out[1].type, s.ilu_out[1].index, s.ilu_out[1].mask);
    log(line);
  }
}

// EV-0238: mirrors parse()'s walk so the hash covers exactly the bytes the
// translation reads. FNV-1a keeps the per-draw check to a few hundred reads.
uint64_t hash_source(uint32_t object_va) {
  if (object_va < guest::kImageBase || object_va >= guest::kArenaBase + guest::kArenaSize ||
      (object_va & 3) != 0) {
    return 0;
  }
  uint64_t hash = 1469598103934665603ull;
  auto mix = [&hash](uint32_t value) {
    hash ^= value;
    hash *= 1099511628211ull;
  };
  const uint32_t* cursor = guest::ptr<const uint32_t>(object_va + 0x114);
  uint32_t count = 0;
  uint32_t chunks = 0;
  for (uint32_t guard = 0; guard < 64; ++guard) {
    const uint32_t header = *cursor;
    if ((header & 0xFFFu) != 0xB00u) {
      break;
    }
    const uint32_t chunk_dwords = (header >> 18) & 0x3FFu;
    if (chunk_dwords == 0 || (chunk_dwords & 3u) != 0 || chunk_dwords > 32 ||
        count + chunk_dwords / 4 > kMaxInstructions) {
      break;
    }
    mix(header);
    cursor += 1;
    for (uint32_t i = 0; i < chunk_dwords; ++i) {
      mix(cursor[i]);
    }
    cursor += chunk_dwords;
    count += chunk_dwords / 4;
    ++chunks;
  }
  if (chunks == 0) {
    return 0;
  }
  for (uint32_t i = 0; i < 16 * 4; ++i) {
    mix(guest::ref<uint32_t>(object_va + 0x10 + i * 4));
  }
  return hash != 0 ? hash : 1;
}

bool parse(uint32_t object_va, Program* program) {
  std::memset(program, 0, sizeof(*program));
  if (object_va < guest::kImageBase || object_va >= guest::kArenaBase + guest::kArenaSize ||
      (object_va & 3) != 0) {
    return false;
  }
  program->object = object_va;
  // EV-0152: the assembled stream at +0x114 is a sequence of NV2A upload
  // packets written by FUN_00369410 (decomp cvs_369720_sp.c /
  // vsasm_sp.c): each chunk is {u32 header = n*0x40000 + 0xB00, n dwords of
  // vertex-program payload} with n <= 32. A shader longer than 8 instructions
  // spans several chunks; the stream ends where the declaration packets
  // begin (FUN_00369620 emits {0x41ea4, count} then (n<<20)|0xB80 chunks).
  uint32_t count = 0;
  {
    const uint32_t* cursor = guest::ptr<const uint32_t>(object_va + 0x114);
    for (uint32_t guard = 0; guard < 64; ++guard) {
      const uint32_t header = *cursor;
      if ((header & 0xFFFu) != 0xB00u) {
        break;
      }
      const uint32_t chunk_dwords = (header >> 18) & 0x3FFu;
      if (chunk_dwords == 0 || (chunk_dwords & 3u) != 0 || chunk_dwords > 32 ||
          count + chunk_dwords / 4 > kMaxInstructions) {
        break;
      }
      cursor += 1;
      for (uint32_t i = 0; i < chunk_dwords; i += 4) {
        DecodeStep(&program->steps[count++], cursor + i);
      }
      cursor += chunk_dwords;
    }
  }
  if (count == 0) {
    return false;
  }
  // Declaration entries: {stream, ?, byte offset, type} at +0x10 + r*0x10.
  for (uint32_t r = 0; r < 16; ++r) {
    // EV-0175: the declaration record is {pad, stream, offset, type} - xvs.cpp
    // reads stream from record[1] (@+0x14), not record[0]. record[0] is unused
    // padding; reading it as the stream pinned every attribute to stream 0.
    const uint32_t stream = guest::ref<uint32_t>(object_va + 0x14 + r * 0x10);
    const uint32_t offset = guest::ref<uint32_t>(object_va + 0x18 + r * 0x10);
    const uint32_t type = guest::ref<uint32_t>(object_va + 0x1C + r * 0x10);
    program->decl_stream[r] = stream & 0xFu;
    program->decl_offset[r] = offset & 0xFFu;
    program->decl_type[r] = type & 0xFFu;
  }
  program->ui_uv_flip = program->decl_type[0] == 0x32 && program->decl_type[1] == 0x40 &&
                        program->decl_type[2] == 0x22;
  program->instruction_count = count;
  program->valid = true;
  return true;
}

namespace {
void (*g_trace_log)(const char*) = nullptr;
bool g_trace_on = false;
}  // namespace

void set_trace(void (*log)(const char* text), bool enable) {
  g_trace_log = log;
  g_trace_on = enable && log != nullptr;
}

void run_streams(const Program& program, const float* constants,
                 const uint8_t* const* streams, Result* result) {
  // EV-0172: BF2MC_FOG_ZERO restores the old zero default for A/B captures.
  static const float kFogDefault = std::getenv("BF2MC_FOG_ZERO") != nullptr ? 0.0f : 1.0f;
  Machine machine{};
  for (uint32_t c = 0; c < 4; ++c) {
    machine.output[kOutputPos][c] = c == 3 ? 1.0f : 0.0f;
    machine.output[kOutputDiffuse][c] = 1.0f;
    machine.output[kOutputSpecular][c] = 1.0f;
    // EV-0172 HYPOTHESIS: an unwritten oFog must read as "no fog" (1.0); the
    // driver's pre-transformed overlay shader writes only oPos, and the mission
    // frame is otherwise fully covered by a black 1-FOG fade quad.
    machine.output[kOutputFog][c] = kFogDefault;
    machine.output[kOutputPointSize][c] = c == 0 ? 1.0f : 0.0f;
    for (uint32_t t = 0; t < 4; ++t) {
      machine.output[kOutputTex0 + t][c] = c == 3 ? 1.0f : 0.0f;
    }
  }
  FetchVertexInputs(machine, program, streams);

  for (uint32_t i = 0; i < program.instruction_count; ++i) {
    const Step& step = program.steps[i];
    float a[4] = {0.0f, 0.0f, 0.0f, 0.0f};
    float b[4] = {0.0f, 0.0f, 0.0f, 0.0f};
    float c[4] = {0.0f, 0.0f, 0.0f, 0.0f};
    float mac_result[4] = {0.0f, 0.0f, 0.0f, 0.0f};
    float ilu_result[4] = {0.0f, 0.0f, 0.0f, 0.0f};
    if (step.mac_op != kOpNop) {
      Fetch(machine, step.a, constants, a);
      Fetch(machine, step.b, constants, b);
      Fetch(machine, step.c, constants, c);
      MacOperation(step.mac_op, a, b, c, mac_result);
    }
    if (step.ilu_op != kOpNop) {
      Fetch(machine, step.c, constants, c);
      IluOperation(step.ilu_op, c, ilu_result);
    }
    if (step.mac_op != kOpNop) {
      WriteOutput(machine, step.mac_out[0], mac_result);
      WriteOutput(machine, step.mac_out[1], mac_result);
    }
    if (step.ilu_op != kOpNop) {
      WriteOutput(machine, step.ilu_out[0], ilu_result);
      WriteOutput(machine, step.ilu_out[1], ilu_result);
    }
    if (g_trace_on) {
      char line[512];
      std::snprintf(
          line, sizeof(line),
          "[vstrace] %u mac=%u ilu=%u a=[%g %g %g %g] b=[%g %g %g %g] c=[%g %g %g %g] "
          "mr=[%g %g %g %g] ir=[%g %g %g %g] r0=[%g %g %g %g] r2=[%g %g %g %g] "
          "r11=[%g %g %g %g] opos=[%g %g %g %g]",
          i, step.mac_op, step.ilu_op, a[0], a[1], a[2], a[3], b[0], b[1], b[2], b[3],
          c[0], c[1], c[2], c[3], mac_result[0], mac_result[1], mac_result[2],
          mac_result[3], ilu_result[0], ilu_result[1], ilu_result[2], ilu_result[3],
          machine.temp[0][0], machine.temp[0][1], machine.temp[0][2], machine.temp[0][3],
          machine.temp[2][0], machine.temp[2][1], machine.temp[2][2], machine.temp[2][3],
          machine.temp[11][0], machine.temp[11][1], machine.temp[11][2], machine.temp[11][3],
          machine.output[kOutputPos][0], machine.output[kOutputPos][1],
          machine.output[kOutputPos][2], machine.output[kOutputPos][3]);
      g_trace_log(line);
    }
  }

  std::memcpy(result->position, machine.output[kOutputPos], sizeof(result->position));
  std::memcpy(result->diffuse, machine.output[kOutputDiffuse], sizeof(result->diffuse));
  std::memcpy(result->specular, machine.output[kOutputSpecular], sizeof(result->specular));
  result->fog = machine.output[kOutputFog][0];
  for (uint32_t t = 0; t < 4; ++t) {
    std::memcpy(result->texcoord[t], machine.output[kOutputTex0 + t], 4 * sizeof(float));
  }
}

void run(const Program& program, const float* constants, const uint8_t* vertex, uint32_t stride,
         Result* result) {
  (void)stride;  // stream 0 vertices arrive already advanced per index
  const uint8_t* streams[16] = {};
  streams[0] = vertex;
  run_streams(program, constants, streams, result);
}

}  // namespace nv2a_vs
