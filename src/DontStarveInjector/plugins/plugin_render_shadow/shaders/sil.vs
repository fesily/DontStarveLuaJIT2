// Silhouette pass vertex shader.
//
// Same vertex layout and atlas-page decode as the shipping anim.vs: POS2D_UV is
// {x, y, u + samplerIndex * 2, v}. The silhouette adds no geometry work of its
// own - the CPU has already sheared the world matrix onto the ground plane - and
// reads the shadow alpha from MatrixW[2][3]. The vertex input's z is 0, so that
// element cannot reach clip w.

uniform mat4 MatrixP;

uniform mat4 MatrixV;

uniform mat4 MatrixW;

attribute vec4 POS2D_UV;

varying vec3 PS_TEXCOORD;

varying float PS_ALPHA;

void main()
{
	vec3 POSITION = vec3(POS2D_UV.xy, 0);

	float samplerIndex = floor(POS2D_UV.z / 2.0);
	vec3 TEXCOORD0 = vec3(POS2D_UV.z - 2.0 * samplerIndex, POS2D_UV.w, samplerIndex);

	vec4 world_pos = MatrixW * vec4(POSITION, 1.0);

	mat4 mtxPV = MatrixP * MatrixV;
	gl_Position = mtxPV * world_pos;

	PS_TEXCOORD = TEXCOORD0;
	PS_ALPHA = MatrixW[2][3];
}
