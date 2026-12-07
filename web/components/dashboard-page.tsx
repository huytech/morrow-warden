import { redirect } from "next/navigation";
import { currentSession } from "../lib/auth";
import { Dashboard, type View } from "./dashboard";

export async function DashboardPage({ initialView }: { initialView: View }) {
  const session = await currentSession();
  if (!session) redirect("/login");
  return <Dashboard standalone={process.env.WARDEN_MODE === "standalone"} username={session.sub} initialView={initialView} />;
}
