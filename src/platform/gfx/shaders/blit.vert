#version 450
layout(location = 0) in vec4 aPos;
layout(location = 1) in vec4 aT0;
layout(location = 2) in vec4 aT1;
layout(location = 3) in vec4 aT2;
layout(location = 4) in vec4 aT3;
layout(location = 5) in vec4 aDiffuse;
layout(location = 6) in vec4 aSpecular;
layout(location = 7) in float aFog;
layout(location = 0) out vec4 vT0;
layout(location = 1) out vec4 vT1;
layout(location = 2) out vec4 vT2;
layout(location = 3) out vec4 vT3;
layout(location = 4) out vec4 vDiffuse;
layout(location = 5) out vec4 vSpecular;
layout(location = 6) out float vFog;
void main() {
	gl_Position = vec4(aPos.xy, aPos.z, 1.0);
	vT0 = aT0;
	vT1 = aT1;
	vT2 = aT2;
	vT3 = aT3;
	vDiffuse = aDiffuse;
	vSpecular = aSpecular;
	vFog = aFog;
}
