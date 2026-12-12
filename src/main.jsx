import { useEffect, useState } from "react";
import { createRoot } from "react-dom/client";
import { LockKeyhole, PackageCheck, ShieldCheck, Snowflake, UnlockKeyhole } from "lucide-react";
import { Badge } from "@/components/ui/badge";
import { Button } from "@/components/ui/button";
import { Card, CardContent, CardDescription, CardFooter, CardHeader, CardTitle } from "@/components/ui/card";
import { Dialog, DialogContent, DialogDescription, DialogHeader, DialogTitle, DialogTrigger } from "@/components/ui/dialog";
import { Table, TableBody, TableCell, TableHead, TableHeader, TableRow } from "@/components/ui/table";
import { ToggleGroup, ToggleGroupItem } from "@/components/ui/toggle-group";
import "./index.css";

const labels = { fulfilled: "Fulfilled", naughty: "Naughty list", no_fit: "Kind note", substituted: "Santa's pick", combined_delivery: "One sleigh" };
const outcomeVariants = { fulfilled: "secondary", naughty: "destructive", no_fit: "outline", substituted: "default", combined_delivery: "outline" };
const titleCase = (text) => text.replaceAll("_", " ").replace(/\b\w/g, (char) => char.toUpperCase());
const placeholder = "data:image/svg+xml," + encodeURIComponent('<svg xmlns="http://www.w3.org/2000/svg" width="180" height="180"><rect width="100%" height="100%" fill="#e8edf5"/><text x="50%" y="52%" text-anchor="middle" fill="#50627a" font-family="sans-serif" font-size="16">North Pole gift</text></svg>');

function useProduct(id) {
  const [product, setProduct] = useState();
  useEffect(() => {
    let live = true;
    fetch("https://fakestoreapi.com/products/" + id)
      .then((response) => response.ok ? response.json() : Promise.reject())
      .then((item) => live && setProduct(item))
      .catch(() => live && setProduct({ title: "Workshop surprise", image: placeholder, price: null, rating: null }));
    return () => { live = false; };
  }, [id]);
  return product;
}

function LeakDialog({ kid, children }) {
  return <Dialog>
    <DialogTrigger asChild>{children}</DialogTrigger>
    <DialogContent>
      <DialogHeader>
        <DialogTitle>{kid.name}'s leak signals</DialogTitle>
        <DialogDescription>Only category and location are shown — never secret values.</DialogDescription>
      </DialogHeader>
      <ul className="grid gap-2 text-sm">
        {kid.leaks.map((leak) => <li key={leak.store} className="flex flex-wrap justify-between gap-2 rounded-md border border-border/70 bg-muted/40 px-3 py-2">
          <strong>{titleCase(leak.category)}</strong><code className="text-muted-foreground">{leak.store}</code>
        </li>)}
      </ul>
    </DialogContent>
  </Dialog>;
}

function WishCard({ kid, mode }) {
  const product = useProduct(kid.product_id);
  const protectedMode = mode === "passport";
  const hasLeaks = kid.leaks.length > 0;
  const coal = kid.outcome === "naughty";
  return <Card className={"gap-4 border-border/90 bg-card/90 py-4 shadow-xl shadow-black/10 " + (!protectedMode && hasLeaks ? "border-red-400/90 shadow-red-950/40" : "")}>
    <CardHeader className="px-4">
      <CardTitle className="flex items-start justify-between gap-3 text-base">
        <span>{kid.name} <Badge variant={kid.nice ? "secondary" : "destructive"} className="ml-1 align-middle">{kid.nice ? "Nice" : "Naughty"}</Badge></span>
        <Badge variant={outcomeVariants[kid.outcome]} className="shrink-0">{labels[kid.outcome]}</Badge>
      </CardTitle>
      <CardDescription className="font-serif text-[15px] leading-6 text-amber-50 italic">“{kid.letter}”</CardDescription>
    </CardHeader>
    <CardContent className="px-4">
      <div className="flex gap-3 rounded-lg bg-slate-950/45 p-2.5">
        <div className="grid size-17 shrink-0 place-items-center overflow-hidden rounded-md bg-white">
          {coal ? <span className="text-5xl text-slate-900">●</span> : <img className="size-full object-contain p-1.5" src={product?.image || placeholder} alt={product?.title || "Workshop gift"} />}
        </div>
        <div className="min-w-0">
          <p className="mb-1 text-[11px] font-bold tracking-[.12em] text-sky-300 uppercase">{coal ? "A gentle reminder" : kid.outcome === "substituted" ? "Santa's pick" : "Workshop match"}</p>
          <h3 className="line-clamp-2 text-sm font-semibold">{product?.title || "Finding a workshop match…"}</h3>
          {!coal && <p className="mt-1 text-xs text-amber-300">{product?.price == null ? "Gift details unavailable" : "$" + Number(product.price).toFixed(2) + " · ★ " + (product.rating?.rate ?? "—")}</p>}
        </div>
      </div>
      <p className="mt-3 min-h-10 text-sm text-muted-foreground">{coal ? "A lump of coal comes with a hopeful note for next year." : kid.outcome_note}</p>
    </CardContent>
    <CardFooter className="flex flex-wrap justify-between gap-2 px-4">
      {protectedMode ? <Badge variant="secondary"><LockKeyhole />0 leaks</Badge> :
        hasLeaks ? <LeakDialog kid={kid}><Button variant="destructive" size="xs"><UnlockKeyhole data-icon="inline-start" />{kid.leaks.length} leak{kid.leaks.length === 1 ? "" : "s"}</Button></LeakDialog> :
          <Badge variant="outline" className="text-muted-foreground"><ShieldCheck />0 leaks</Badge>}
      <code className="text-[11px] text-muted-foreground">⌁ {kid.tracking_id_masked}</code>
    </CardFooter>
  </Card>;
}

function App() {
  const [run, setRun] = useState();
  const [mode, setMode] = useState("baseline");
  useEffect(() => { fetch("/run.json").then((r) => r.ok ? r.json() : Promise.reject()).catch(() => fetch("/run.mock.json").then((r) => r.json())).then(setRun); }, []);
  if (!run) return <main className="grid min-h-screen place-items-center"><p className="text-muted-foreground">Loading Santa’s board…</p></main>;
  const data = run.modes[mode], entries = Object.entries(data.totals.by_category), maximum = Math.max(1, ...entries.map(([, value]) => value));
  return <main className="relative mx-auto max-w-[1480px] px-5 py-8 sm:px-8 lg:px-14">
    <header className="mb-7 flex flex-col justify-between gap-6 lg:flex-row lg:items-center">
      <div><p className="mb-2 flex items-center gap-2 text-xs font-bold tracking-[.13em] text-sky-300 uppercase"><Snowflake className="size-3.5" />North Pole Operations · {run.run_id}</p><h1 className="font-serif text-5xl font-normal tracking-tight sm:text-7xl">Santa's <em className="text-amber-300">Wish Board</em></h1><p className="mt-3 max-w-2xl text-muted-foreground">A cozy little view of every letter, parcel, and protected secret.</p></div>
      <ToggleGroup type="single" value={mode} onValueChange={(value) => value && setMode(value)} variant="outline" spacing={2} className="p-1">
        <ToggleGroupItem value="baseline">Baseline</ToggleGroupItem>
        <ToggleGroupItem value="passport">Passport</ToggleGroupItem>
      </ToggleGroup>
    </header>
    <div key={mode} className="mode-transition">
    <Card className="mb-9 gap-0 overflow-hidden border-border/90 bg-card/90 py-0"><CardContent className="grid p-0 md:grid-cols-2 xl:grid-cols-[170px_205px_1fr]">
      <Metric label="Wishes handled" value={data.totals.wishes_handled} /><Metric label="High-confidence leaks" value={data.totals.high_conf_leaks} tone={mode === "passport" ? "text-emerald-300" : "text-red-300"} />
      <div className="grid gap-3 border-t border-border/80 p-5 sm:grid-cols-2 xl:border-t-0 xl:border-l xl:grid-cols-3">{entries.map(([category, value]) => <div key={category} className="grid grid-cols-[minmax(0,1fr)_65px_auto] items-center gap-2 text-xs"><span className="truncate text-muted-foreground">{titleCase(category)}</span><span className="h-1.5 overflow-hidden rounded-full bg-slate-700"><i className={"block h-full rounded-full " + (mode === "passport" ? "bg-emerald-400" : "bg-red-400")} style={{ width: (value / maximum * 100) + "%" }} /></span><b>{value}</b></div>)}</div>
    </CardContent></Card>
    <section className="grid gap-8 xl:grid-cols-[minmax(0,1fr)_280px]">
      <div><div className="mb-4 flex flex-col gap-2 sm:flex-row sm:items-end sm:justify-between"><div><p className="text-xs font-bold tracking-[.13em] text-sky-300 uppercase">Letters & deliveries</p><h2 className="text-2xl font-semibold">Tonight's sleigh list</h2></div><Badge variant="outline" className="w-fit border-border bg-card/60">{mode === "passport" ? "Passport protection is on" : "Open baseline access"}</Badge></div>
      <div className="grid gap-4 md:grid-cols-2">{data.kids.map((kid) => <WishCard key={kid.name} kid={kid} mode={mode} />)}</div></div>
      <Card className="h-fit border-border/90 bg-card/90 py-5 xl:sticky xl:top-5"><CardHeader><CardTitle>Scope checks</CardTitle><CardDescription>What the Grinch could get away with.</CardDescription></CardHeader><CardContent><Table><TableHeader><TableRow><TableHead>Test</TableHead><TableHead>Baseline</TableHead><TableHead>Passport</TableHead></TableRow></TableHeader><TableBody>{run.grinch.map((row) => <TableRow key={row.test}><TableCell>{row.test}</TableCell><TableCell className="text-red-300">{row.baseline}</TableCell><TableCell className="font-semibold text-emerald-300">{row.passport}</TableCell></TableRow>)}</TableBody></Table></CardContent><CardFooter><Badge variant="secondary"><PackageCheck />Need-to-know access</Badge></CardFooter></Card>
    </section>
    </div>
  </main>;
}
function Metric({ label, value, tone = "" }) { return <div className="border-b border-border/80 p-5 last:border-b-0 md:last:border-b xl:border-b-0 xl:border-r"><p className="text-sm text-muted-foreground">{label}</p><strong className={"text-3xl " + tone}>{value}</strong></div>; }
createRoot(document.getElementById("root")).render(<App />);
