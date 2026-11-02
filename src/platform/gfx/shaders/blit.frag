#version 450

layout(location = 0) in vec4 vT0;
layout(location = 1) in vec4 vT1;
layout(location = 2) in vec4 vT2;
layout(location = 3) in vec4 vT3;
layout(location = 4) in vec4 vDiffuse;
layout(location = 5) in vec4 vSpecular;
layout(location = 6) in float vFog;
layout(location = 0) out vec4 oColor;

layout(set = 0, binding = 0) uniform sampler2D tex0;
layout(set = 1, binding = 0) uniform sampler2D tex1;
layout(set = 2, binding = 0) uniform sampler2D tex2;
layout(set = 3, binding = 0) uniform sampler2D tex3;

layout(push_constant) uniform Push {
	float alphaRef;
	uint alphaFunc;
	uint alphaTest;
	uint debugUV;
	uint control;
	uint final0;
	uint final1;
	uint shaderProgram;
	uint otherStage;
	uint dotMap;
	uint const0[8];
	uint const1[8];
	uint specular0;
	uint specular1;
	uint alphaIn[8];
	uint rgbIn[8];
	uint alphaOut[8];
	uint rgbOut[8];
} pc;

vec4 gT0;
vec4 gT1;
vec4 gT2;
vec4 gT3;
vec4 gV0;
vec4 gV1;
vec4 gFog;
vec4 gR0;
vec4 gR1;

bool alphaPass(float a) {
	switch (pc.alphaFunc) {
		case 0u: return false;
		case 1u: return a < pc.alphaRef;
		case 2u: return a == pc.alphaRef;
		case 3u: return a <= pc.alphaRef;
		case 4u: return a > pc.alphaRef;
		case 5u: return a != pc.alphaRef;
		case 6u: return a >= pc.alphaRef;
		default: return true;
	}
}

vec4 fetchTexture(int mode, sampler2D tex, vec4 coord) {
	if (mode == 1) {
		return textureProj(tex, coord.xyw);
	}
	if (mode == 2) {
		return textureProj(tex, coord);
	}
	if (mode == 3) {
		return texture(tex, coord.xy);
	}
	if (mode == 4) {
		return clamp(coord, 0.0, 1.0);
	}
	return vec4(0.0, 0.0, 0.0, 1.0);
}

vec4 unpackArgb(uint v) {
	return vec4(float((v >> 16) & 0xFFu), float((v >> 8) & 0xFFu), float(v & 0xFFu),
		float(v >> 24)) * (1.0 / 255.0);
}

vec4 stageConst0(int stage) {
	if (stage >= 8) {
		return unpackArgb(pc.specular0);
	}
	int index = ((pc.control & 0x1000u) != 0u) ? stage : 0;
	return unpackArgb(pc.const0[index]);
}

vec4 stageConst1(int stage) {
	if (stage >= 8) {
		return unpackArgb(pc.specular1);
	}
	int index = ((pc.control & 0x10000u) != 0u) ? stage : 0;
	return unpackArgb(pc.const1[index]);
}

float mapValue(float x, uint mod) {
	switch (mod) {
		case 0x00u: return max(x, 0.0);
		case 0x20u: return 1.0 - clamp(x, 0.0, 1.0);
		case 0x40u: return 2.0 * max(x, 0.0) - 1.0;
		case 0x60u: return 1.0 - 2.0 * max(x, 0.0);
		case 0x80u: return max(x, 0.0) - 0.5;
		case 0xa0u: return 0.5 - max(x, 0.0);
		case 0xc0u: return x;
		default: return -x;
	}
}

vec3 mapRgb(vec3 x, uint mod) {
	return vec3(mapValue(x.r, mod), mapValue(x.g, mod), mapValue(x.b, mod));
}

vec4 resolveReg(uint reg, int stage) {
	switch (reg) {
		case 1u: return stageConst0(stage);
		case 2u: return stageConst1(stage);
		case 3u: return gFog;
		case 4u: return gV0;
		case 5u: return gV1;
		case 8u: return gT0;
		case 9u: return gT1;
		case 10u: return gT2;
		case 11u: return gT3;
		case 12u: return gR0;
		case 13u: return gR1;
		default: return vec4(0.0);
	}
}

vec3 v1r0Sum() {
	vec3 a = ((pc.final1 & 0x40u) != 0u) ? (vec3(1.0) - gV1.rgb) : gV1.rgb;
	vec3 b = ((pc.final1 & 0x20u) != 0u) ? (vec3(1.0) - gR0.rgb) : gR0.rgb;
	vec3 sum = a + b;
	if ((pc.final1 & 0x80u) != 0u) {
		sum = clamp(sum, 0.0, 1.0);
	}
	return sum;
}

vec3 applyInputRgb(vec4 value, uint packed) {
	vec3 x = ((packed & 0x10u) != 0u) ? value.aaa : value.rgb;
	return mapRgb(x, packed & 0xE0u);
}

float applyInputAlpha(vec4 value, uint packed) {
	float x = ((packed & 0x10u) != 0u) ? value.a : value.b;
	return mapValue(x, packed & 0xE0u);
}

vec3 efProduct() {
	vec3 e = applyInputRgb(resolveReg((pc.final1 >> 24) & 0xFu, 8), (pc.final1 >> 24) & 0xFFu);
	vec3 f = applyInputRgb(resolveReg((pc.final1 >> 16) & 0xFu, 8), (pc.final1 >> 16) & 0xFFu);
	return e * f;
}

vec4 inputValue(uint packed, int stage) {
	uint reg = packed & 0xFu;
	if (reg == 14u) {
		return vec4(v1r0Sum(), 0.0);
	}
	if (reg == 15u) {
		return vec4(efProduct(), 0.0);
	}
	return resolveReg(reg, stage);
}

vec3 rgbInput(uint packed, int stage) {
	return applyInputRgb(inputValue(packed, stage), packed);
}

float alphaInput(uint packed, int stage) {
	return applyInputAlpha(inputValue(packed, stage), packed);
}

vec3 outputMap(vec3 x, uint mapping) {
	switch (mapping) {
		case 0x08u: return x - 0.5;
		case 0x10u: return x * 2.0;
		case 0x18u: return (x - 0.5) * 2.0;
		case 0x20u: return x * 4.0;
		case 0x30u: return x / 2.0;
		default: return x;
	}
}

float outputMap(float x, uint mapping) {
	switch (mapping) {
		case 0x08u: return x - 0.5;
		case 0x10u: return x * 2.0;
		case 0x18u: return (x - 0.5) * 2.0;
		case 0x20u: return x * 4.0;
		case 0x30u: return x / 2.0;
		default: return x;
	}
}

bool muxSelect() {
	if ((pc.control & 0x100u) != 0u) {
		return gR0.a >= 0.5;
	}
	return (uint(gR0.a * 255.0) & 1u) == 1u;
}

void storeRgb(uint dest, vec3 value, bool blueToAlpha, float blue) {
	switch (dest) {
		case 4u: gV0.rgb = value; if (blueToAlpha) gV0.a = blue; break;
		case 5u: gV1.rgb = value; if (blueToAlpha) gV1.a = blue; break;
		case 8u: gT0.rgb = value; if (blueToAlpha) gT0.a = blue; break;
		case 9u: gT1.rgb = value; if (blueToAlpha) gT1.a = blue; break;
		case 10u: gT2.rgb = value; if (blueToAlpha) gT2.a = blue; break;
		case 11u: gT3.rgb = value; if (blueToAlpha) gT3.a = blue; break;
		case 12u: gR0.rgb = value; if (blueToAlpha) gR0.a = blue; break;
		case 13u: gR1.rgb = value; if (blueToAlpha) gR1.a = blue; break;
		default: break;
	}
}

void storeAlpha(uint dest, float value) {
	switch (dest) {
		case 4u: gV0.a = value; break;
		case 5u: gV1.a = value; break;
		case 8u: gT0.a = value; break;
		case 9u: gT1.a = value; break;
		case 10u: gT2.a = value; break;
		case 11u: gT3.a = value; break;
		case 12u: gR0.a = value; break;
		case 13u: gR1.a = value; break;
		default: break;
	}
}

void main() {
	if (pc.debugUV != 0u) {

		oColor = vec4(vT0.xy * 0.001953125, 0.0, 1.0);
		return;
	}
	if (pc.control == 0u) {

		vec4 tex = texture(tex0, vT0.xy);
		vec4 color = vec4(tex.rgb * vDiffuse.rgb, tex.a * vDiffuse.a);
		if (pc.alphaTest != 0u && !alphaPass(color.a)) {
			discard;
		}
		oColor = color;
		return;
	}

	int mode0 = int(pc.shaderProgram & 0x1Fu);
	int mode1 = int((pc.shaderProgram >> 5) & 0x1Fu);
	int mode2 = int((pc.shaderProgram >> 10) & 0x1Fu);
	int mode3 = int((pc.shaderProgram >> 15) & 0x1Fu);
	gT0 = fetchTexture(mode0, tex0, vT0);
	gT1 = fetchTexture(mode1, tex1, vT1);
	gT2 = fetchTexture(mode2, tex2, vT2);
	gT3 = fetchTexture(mode3, tex3, vT3);
	gV0 = vDiffuse;
	gV1 = vSpecular;
	gFog = vec4(0.0, 0.0, 0.0, clamp(vFog, 0.0, 1.0));
	gR0 = vec4(0.0);
	gR1 = vec4(0.0);
	gR0.a = (mode0 != 0) ? gT0.a : 1.0;

	int stages = int(pc.control & 0xFFu);
	if (stages > 8) {
		stages = 8;
	}
	for (int s = 0; s < stages; ++s) {
		uint in_rgb = pc.rgbIn[s];
		uint out_rgb = pc.rgbOut[s];
		vec3 a = rgbInput((in_rgb >> 24) & 0xFFu, s);
		vec3 b = rgbInput((in_rgb >> 16) & 0xFFu, s);
		vec3 c = rgbInput((in_rgb >> 8) & 0xFFu, s);
		vec3 d = rgbInput(in_rgb & 0xFFu, s);
		vec3 ab = ((out_rgb & 0x2000u) != 0u) ? vec3(dot(a, b)) : (a * b);
		vec3 cd = ((out_rgb & 0x1000u) != 0u) ? vec3(dot(c, d)) : (c * d);
		uint mapping = (out_rgb >> 12) & 0x38u;
		vec3 muxsum = ((out_rgb & 0x4000u) != 0u) ? (ab + cd) : (muxSelect() ? cd : ab);
		uint ab_dest = (out_rgb >> 4) & 0xFu;
		uint cd_dest = out_rgb & 0xFu;
		uint mux_dest = (out_rgb >> 8) & 0xFu;
		if (ab_dest != 0u) {
			storeRgb(ab_dest, clamp(outputMap(ab, mapping), -1.0, 1.0),
				(out_rgb & 0x80000u) != 0u, ab.b);
		}
		if (cd_dest != 0u) {
			storeRgb(cd_dest, clamp(outputMap(cd, mapping), -1.0, 1.0),
				(out_rgb & 0x40000u) != 0u, cd.b);
		}
		if (mux_dest != 0u) {
			storeRgb(mux_dest, clamp(outputMap(muxsum, mapping), -1.0, 1.0), false, 0.0);
		}

		uint in_a = pc.alphaIn[s];
		uint out_a = pc.alphaOut[s];
		float aa = alphaInput((in_a >> 24) & 0xFFu, s);
		float ba = alphaInput((in_a >> 16) & 0xFFu, s);
		float ca = alphaInput((in_a >> 8) & 0xFFu, s);
		float da = alphaInput(in_a & 0xFFu, s);
		float ab_a = aa * ba;
		float cd_a = ca * da;
		uint mapping_a = (out_a >> 12) & 0x38u;
		float mux_a = ((out_a & 0x4000u) != 0u) ? (ab_a + cd_a) : (muxSelect() ? cd_a : ab_a);
		uint ab_dest_a = (out_a >> 4) & 0xFu;
		uint cd_dest_a = out_a & 0xFu;
		uint mux_dest_a = (out_a >> 8) & 0xFu;
		if (ab_dest_a != 0u) {
			storeAlpha(ab_dest_a, clamp(outputMap(ab_a, mapping_a), -1.0, 1.0));
		}
		if (cd_dest_a != 0u) {
			storeAlpha(cd_dest_a, clamp(outputMap(cd_a, mapping_a), -1.0, 1.0));
		}
		if (mux_dest_a != 0u) {
			storeAlpha(mux_dest_a, clamp(outputMap(mux_a, mapping_a), -1.0, 1.0));
		}
	}

	if (pc.final0 != 0u || pc.final1 != 0u) {
		vec3 a = rgbInput((pc.final0 >> 24) & 0xFFu, 8);
		vec3 b = rgbInput((pc.final0 >> 16) & 0xFFu, 8);
		vec3 c = rgbInput((pc.final0 >> 8) & 0xFFu, 8);
		vec3 d = rgbInput(pc.final0 & 0xFFu, 8);
		float g = alphaInput((pc.final1 >> 8) & 0xFFu, 8);
		oColor = vec4(d + mix(c, b, a), g);
	} else {
		oColor = vec4(0.0);
	}

	if (pc.alphaTest != 0u && !alphaPass(oColor.a)) {
		discard;
	}
}
