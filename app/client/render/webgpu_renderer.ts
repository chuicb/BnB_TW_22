/**
 * WebGPU 1:1 Sprite Batching & Tilemap Renderer
 * WGSL Shader Pipeline for Pixel-Perfect 800x600 BnB Render
 */

export const WGSL_SPRITE_SHADER = /* wgsl */ `
struct VertexInput {
  @location(0) position: vec2<f32>,
  @location(1) uv: vec2<f32>,
  @location(2) color: vec4<f32>,
};

struct VertexOutput {
  @builtin(position) position: vec4<f32>,
  @location(0) uv: vec2<f32>,
  @location(1) color: vec4<f32>,
};

struct Uniforms {
  screenSize: vec2<f32>,
};

@group(0) @binding(0) var<uniform> uniforms: Uniforms;
@group(0) @binding(1) var spriteSampler: sampler;
@group(0) @binding(2) var spriteTexture: texture_2d<f32>;

@vertex
fn vs_main(in: VertexInput) -> VertexOutput {
  var out: VertexOutput;
  // Convert 0..800, 0..600 pixel coordinates to -1..1 NDC
  let ndcX = (in.position.x / uniforms.screenSize.x) * 2.0 - 1.0;
  let ndcY = 1.0 - (in.position.y / uniforms.screenSize.y) * 2.0;

  out.position = vec4<f32>(ndcX, ndcY, 0.0, 1.0);
  out.uv = in.uv;
  out.color = in.color;
  return out;
}

@fragment
fn fs_main(in: VertexOutput) -> @location(0) vec4<f32> {
  let texColor = textureSample(spriteTexture, spriteSampler, in.uv);
  let finalColor = texColor * in.color;
  if (finalColor.a < 0.01) {
    discard;
  }
  return finalColor;
}
`;

export interface SpriteQuad {
  x: number;
  y: number;
  w: number;
  h: number;
  u0: number;
  v0: number;
  u1: number;
  v1: number;
  depth: number;
}

export class WebGpuRenderer {
  private canvas: HTMLCanvasElement;
  private ctx: GPUCanvasContext | null = null;
  private device: GPUDevice | null = null;
  private pipeline: GPURenderPipeline | null = null;
  private uniformBuffer: GPUBuffer | null = null;
  private sampler: GPUSampler | null = null;

  constructor(canvas: HTMLCanvasElement) {
    this.canvas = canvas;
  }

  public async init(): Promise<boolean> {
    if (!navigator.gpu) {
      console.warn("WebGPU not supported in this environment, falling back to 2D Canvas context");
      return false;
    }

    try {
      const adapter = await navigator.gpu.requestAdapter();
      if (!adapter) return false;
      this.device = await adapter.requestDevice();
      this.ctx = this.canvas.getContext("webgpu");

      const format = navigator.gpu.getPreferredCanvasFormat();
      this.ctx?.configure({
        device: this.device,
        format,
        alphaMode: "premultiplied",
      });

      const shaderModule = this.device.createShaderModule({
        code: WGSL_SPRITE_SHADER,
      });

      this.pipeline = this.device.createRenderPipeline({
        layout: "auto",
        vertex: {
          module: shaderModule,
          entryPoint: "vs_main",
          buffers: [
            {
              arrayStride: 32, // 2 pos (8) + 2 uv (8) + 4 col (16)
              attributes: [
                { shaderLocation: 0, offset: 0, format: "float32x2" },
                { shaderLocation: 1, offset: 8, format: "float32x2" },
                { shaderLocation: 2, offset: 16, format: "float32x4" },
              ],
            },
          ],
        },
        fragment: {
          module: shaderModule,
          entryPoint: "fs_main",
          targets: [
            {
              format,
              blend: {
                color: {
                  srcFactor: "src-alpha",
                  dstFactor: "one-minus-src-alpha",
                  operation: "add",
                },
                alpha: {
                  srcFactor: "one",
                  dstFactor: "one-minus-src-alpha",
                  operation: "add",
                },
              },
            },
          ],
        },
        primitive: {
          topology: "triangle-list",
        },
      });

      // Screen size uniform
      this.uniformBuffer = this.device.createBuffer({
        size: 16,
        usage: GPUBufferUsage.UNIFORM | GPUBufferUsage.COPY_DST,
      });
      this.device.queue.writeBuffer(
        this.uniformBuffer,
        0,
        new Float32Array([this.canvas.width, this.canvas.height, 0, 0])
      );

      this.sampler = this.device.createSampler({
        magFilter: "nearest",
        minFilter: "nearest",
      });

      return true;
    } catch (e) {
      console.warn("WebGPU initialization failed:", e);
      return false;
    }
  }

  public renderFallback2D(ctx2d: CanvasRenderingContext2D, renderList: SpriteQuad[], textureImg: CanvasImageSource) {
    // Sort by depth for correct isometric layering
    renderList.sort((a, b) => a.depth - b.depth);

    for (const s of renderList) {
      ctx2d.drawImage(
        textureImg,
        s.u0,
        s.v0,
        s.u1 - s.u0,
        s.v1 - s.v0,
        s.x,
        s.y,
        s.w,
        s.h
      );
    }
  }
}
