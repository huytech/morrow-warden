import { redirect } from "next/navigation";
import { Dashboard } from "../components/dashboard";
import { currentSession } from "../lib/auth";

export default async function Page() {
  const session = await currentSession();
  if (!session) redirect("/login");
  return <Dashboard standalone={process.env.WARDEN_MODE === "standalone"} username={session.sub} />;
}
