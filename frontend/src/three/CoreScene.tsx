import { Canvas, useFrame, useThree } from "@react-three/fiber";
import { memo, useEffect, useMemo, useRef } from "react";
import * as THREE from "three";
import type { AgentState } from "../lib/api";
import { STATE_COLOR } from "../lib/tokens";

export interface CoreAgent { key: string; name: string; number: number; state: AgentState }
interface Props { agents: CoreAgent[]; reduced: boolean; onHover: (key: string | null) => void; onSelect: (key: string) => void }

const R = 3.15;
/** Eight stations on two inclined orbital rings; COMMANDER (index 7) sits on the top of the lattice. */
function stationPosition(i: number): THREE.Vector3 {
  if (i === 7) return new THREE.Vector3(0, 2.35, 0.2);
  const ring = i % 2;
  const a = (i / 7) * Math.PI * 2 * (7 / 7) + ring * 0.35;
  const tilt = ring ? 0.55 : -0.4;
  return new THREE.Vector3(Math.cos(a) * R, Math.sin(a * 0.5 + i) * 0.55 + tilt, Math.sin(a) * R * 0.78);
}

function Particles({ count = 520, reduced }: { count?: number; reduced: boolean }) {
  const ref = useRef<THREE.Points>(null!);
  const geo = useMemo(() => {
    const g = new THREE.BufferGeometry();
    const p = new Float32Array(count * 3);
    for (let i = 0; i < count; i++) {
      const r = 4 + Math.random() * 9, t = Math.random() * Math.PI * 2, u = Math.acos(2 * Math.random() - 1);
      p.set([r * Math.sin(u) * Math.cos(t), r * Math.cos(u) * 0.7, r * Math.sin(u) * Math.sin(t)], i * 3);
    }
    g.setAttribute("position", new THREE.BufferAttribute(p, 3));
    return g;
  }, [count]);
  useFrame((_, d) => { if (!reduced) ref.current.rotation.y += d * 0.012; });
  useEffect(() => () => geo.dispose(), [geo]);
  return <points ref={ref} geometry={geo}><pointsMaterial size={0.028} color="#9A968B" transparent opacity={0.55} sizeAttenuation depthWrite={false} /></points>;
}

function Core({ reduced, busy }: { reduced: boolean; busy: boolean }) {
  const inner = useRef<THREE.Mesh>(null!);
  const shell = useRef<THREE.Mesh>(null!);
  const ring1 = useRef<THREE.Mesh>(null!);
  const ring2 = useRef<THREE.Mesh>(null!);
  useFrame(({ clock }, d) => {
    if (reduced) return;
    const t = clock.elapsedTime;
    inner.current.rotation.y += d * (busy ? 0.9 : 0.35);
    inner.current.rotation.x += d * 0.18;
    const s = 1 + Math.sin(t * (busy ? 3.2 : 1.1)) * (busy ? 0.07 : 0.03);
    inner.current.scale.setScalar(s);
    shell.current.rotation.y -= d * 0.1; shell.current.rotation.z += d * 0.05;
    ring1.current.rotation.z += d * 0.25; ring2.current.rotation.x -= d * 0.2;
  });
  return (
    <group>
      <mesh ref={inner}><icosahedronGeometry args={[0.62, 1]} /><meshStandardMaterial color="#D98B5F" emissive="#A8643C" emissiveIntensity={1.7} metalness={0.4} roughness={0.25} flatShading /></mesh>
      <mesh><sphereGeometry args={[0.3, 24, 24]} /><meshBasicMaterial color="#C8F25C" /></mesh>
      <mesh ref={shell}><icosahedronGeometry args={[1.05, 1]} /><meshBasicMaterial color="#C8F25C" wireframe transparent opacity={0.28} /></mesh>
      <mesh ref={ring1} rotation={[Math.PI / 2.4, 0, 0]}><torusGeometry args={[1.55, 0.008, 8, 128]} /><meshBasicMaterial color="#C8F25C" transparent opacity={0.7} /></mesh>
      <mesh ref={ring2} rotation={[Math.PI / 3, 0.6, 0]}><torusGeometry args={[1.85, 0.006, 8, 128]} /><meshBasicMaterial color="#D98B5F" transparent opacity={0.65} /></mesh>
      <pointLight color="#D98B5F" intensity={14} distance={9} />
      <pointLight color="#C8F25C" intensity={6} distance={7} position={[0, 0, 0.5]} />
    </group>
  );
}

function Station({ agent, index, pos, reduced, onHover, onSelect }: { agent: CoreAgent; index: number; pos: THREE.Vector3; reduced: boolean; onHover: Props["onHover"]; onSelect: Props["onSelect"] }) {
  const mesh = useRef<THREE.Mesh>(null!);
  const halo = useRef<THREE.Mesh>(null!);
  const mat = useRef<THREE.MeshStandardMaterial>(null!);
  const pulse = useRef<THREE.Mesh>(null!);
  const hovered = useRef(false);
  const state = useRef<AgentState>(agent.state);
  state.current = agent.state;
  const color = STATE_COLOR[agent.state];
  const lineObj = useMemo(() => {
    const g = new THREE.BufferGeometry().setFromPoints([new THREE.Vector3(0, 0, 0), pos]);
    return new THREE.Line(g, new THREE.LineBasicMaterial({ color: "#9A968B", transparent: true, opacity: 0.22 }));
  }, [pos]);
  useEffect(() => () => { lineObj.geometry.dispose(); (lineObj.material as THREE.Material).dispose(); }, [lineObj]);
  useEffect(() => { (lineObj.material as THREE.LineBasicMaterial).color.set(color); }, [color, lineObj]);

  useFrame(({ clock }, d) => {
    const t = clock.elapsedTime + index;
    const st = state.current;
    const base = hovered.current ? 1.35 : 1;
    let s = base, ei = st === "idle" ? 0.35 : 1.2;
    if (!reduced) {
      mesh.current.rotation.y += d * (st === "processing" ? 1.8 : 0.4);
      mesh.current.rotation.x += d * 0.3;
      if (st === "processing") s = base * (1 + Math.sin(t * 5) * 0.12);
      if (st === "warning") ei = 0.5 + (Math.sin(t * 9) > 0 ? 0.9 : 0);
      if (st === "error") mesh.current.position.x = (Math.random() - 0.5) * 0.04;
    }
    mesh.current.scale.setScalar(s);
    mat.current.emissiveIntensity = ei;
    const h = halo.current;
    h.visible = st === "processing";
    if (h.visible) { const k = reduced ? 0.5 : (t * 0.9) % 1; h.scale.setScalar(1 + k * 1.6); (h.material as THREE.MeshBasicMaterial).opacity = 0.7 * (1 - k); }
    // communication pulse travelling core -> station while processing
    const p = pulse.current;
    p.visible = st === "processing";
    if (p.visible) { const k = reduced ? 0.6 : (t * 0.7) % 1; p.position.copy(pos).multiplyScalar(1 - k); }
  });

  return (
    <group>
      <primitive object={lineObj} />
      <mesh ref={pulse} visible={false}><sphereGeometry args={[0.06, 12, 12]} /><meshBasicMaterial color={color} /></mesh>
      <group position={pos}>
        <mesh ref={mesh}
          onPointerOver={(e) => { e.stopPropagation(); hovered.current = true; document.body.style.cursor = "pointer"; onHover(agent.key); }}
          onPointerOut={() => { hovered.current = false; document.body.style.cursor = ""; onHover(null); }}
          onClick={(e) => { e.stopPropagation(); onSelect(agent.key); }}>
          {agent.key === "commander" ? <dodecahedronGeometry args={[0.3, 0]} /> : <octahedronGeometry args={[0.24, 0]} />}
          <meshStandardMaterial ref={mat} color={color} emissive={color} emissiveIntensity={0.6} metalness={0.5} roughness={0.3} flatShading />
        </mesh>
        <mesh ref={halo} visible={false}><ringGeometry args={[0.3, 0.33, 40]} /><meshBasicMaterial color={color} transparent opacity={0.6} side={THREE.DoubleSide} /></mesh>
      </group>
    </group>
  );
}

function Rig({ reduced, children }: { reduced: boolean; children: React.ReactNode }) {
  const group = useRef<THREE.Group>(null!);
  const { camera, pointer } = useThree();
  useFrame((_, d) => {
    if (reduced) return;
    group.current.rotation.y += d * 0.07;
    camera.position.x += (pointer.x * 1.1 - camera.position.x) * Math.min(1, d * 2);
    camera.position.y += (1.3 + pointer.y * 0.6 - camera.position.y) * Math.min(1, d * 2);
    camera.lookAt(0, 0.2, 0);
  });
  return <group ref={group}>{children}</group>;
}

function Links({ stations }: { stations: THREE.Vector3[] }) {
  const obj = useMemo(() => {
    const pts: THREE.Vector3[] = [];
    for (let i = 0; i < 7; i++) { pts.push(stations[i], stations[(i + 1) % 7]); }
    pts.push(stations[7], stations[0], stations[7], stations[3]);
    const l = new THREE.LineSegments(new THREE.BufferGeometry().setFromPoints(pts), new THREE.LineBasicMaterial({ color: "#D98B5F", transparent: true, opacity: 0.18 }));
    return l;
  }, [stations]);
  useEffect(() => () => { obj.geometry.dispose(); (obj.material as THREE.Material).dispose(); }, [obj]);
  return <primitive object={obj} />;
}

function CoreSceneImpl({ agents, reduced, onHover, onSelect }: Props) {
  const stations = useMemo(() => Array.from({ length: 8 }, (_, i) => stationPosition(i)), []);
  const ordered = useMemo(() => [...agents].sort((a, b) => a.number - b.number).slice(0, 8), [agents]);
  const busy = ordered.some((a) => a.state === "processing");
  return (
    <Canvas dpr={[1, 1.6]} frameloop={reduced ? "demand" : "always"} camera={{ position: [0, 1.3, 8.2], fov: 42 }}
      gl={{ antialias: true, alpha: true, powerPreference: "default" }} onPointerMissed={() => onHover(null)} aria-label="CYBERNOVA core with eight agent nodes">
      <fog attach="fog" args={["#0F0F0E", 8, 22]} />
      <ambientLight intensity={0.35} />
      <Particles reduced={reduced} />
      <Rig reduced={reduced}>
        <Core reduced={reduced} busy={busy} />
        <Links stations={stations} />
        {ordered.map((a, i) => <Station key={a.key} agent={a} index={i} pos={stations[i]} reduced={reduced} onHover={onHover} onSelect={onSelect} />)}
      </Rig>
    </Canvas>
  );
}
export default memo(CoreSceneImpl);
