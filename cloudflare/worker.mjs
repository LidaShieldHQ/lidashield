import { DurableObject } from "cloudflare:workers";

const PORT = 8080;
const IDLE_TIMEOUT_MS = 120_000;
const OPTIONAL_APP_SETTINGS = [
  "DATABASE_URL",
  "VIRUSTOTAL_API_KEY",
  "GOOGLE_CLIENT_ID",
  "GOOGLE_CLIENT_SECRET",
  "STRIPE_SECRET_KEY",
  "STRIPE_WEBHOOK_SECRET",
  "STRIPE_PRICE_SHIELD",
  "STRIPE_PRICE_PRO",
  "ADMIN_EMAILS",
  "LIDA_HYBRID_ENFORCE",
  "LEGAL_CONTACT_EMAIL",
];

export class LidaShieldContainer extends DurableObject {
  async fetch(request) {
    const container = this.ctx.container;
    if (!container.running || !this.ready) {
      this.starting ??= this.startContainer(container).finally(() => {
        this.starting = undefined;
      });
      await this.starting;
    }

    const publicUrl = new URL(request.url);
    const internalUrl = new URL(request.url);
    internalUrl.protocol = "http:";
    internalUrl.host = "container";
    const forwarded = new Request(new Request(internalUrl, request), { redirect: "manual" });
    forwarded.headers.delete("host");
    forwarded.headers.set("x-forwarded-host", publicUrl.host);
    forwarded.headers.set("x-forwarded-proto", publicUrl.protocol.slice(0, -1));
    return container.getTcpPort(PORT).fetch(forwarded);
  }

  async startContainer(container) {
    this.ready = false;
    if (!container.running) {
      const env = {
        APP_URL: this.env.APP_URL,
        FLASK_SECRET_KEY: this.env.FLASK_SECRET_KEY,
      };
      for (const name of OPTIONAL_APP_SETTINGS) {
        if (this.env[name]) env[name] = this.env[name];
      }
      container.start({
        image: container.images.base,
        instance: "lite",
        enableInternet: true,
        env,
      });
    }

    await container.setInactivityTimeout(IDLE_TIMEOUT_MS);
    const port = container.getTcpPort(PORT);
    for (let attempt = 0; attempt < 100; attempt++) {
      try {
        const response = await port.fetch("http://container/health", {
          signal: AbortSignal.timeout(1000),
        });
        const ready = response.ok;
        await response.body?.cancel();
        if (ready) {
          this.ready = true;
          return;
        }
      } catch {
        // Gunicorn may not be listening yet.
      }
      await scheduler.wait(200);
    }
    throw new Error("LidaShield container did not start");
  }
}

export default {
  async fetch(request, env) {
    const production = env.DEPLOYMENT_TIER === "production";
    const stripeKey = env.STRIPE_SECRET_KEY;
    const validStripeKey =
      !stripeKey || (production ? /^(sk|rk)_live_/.test(stripeKey) : stripeKey.startsWith("sk_test_"));
    if (
      (env.FLASK_SECRET_KEY?.length ?? 0) < 32 ||
      !env.APP_URL?.startsWith("https://") ||
      !validStripeKey ||
      (production && (
        env.APP_URL !== "https://www.lidashield.com" ||
        !env.DATABASE_URL ||
        !env.GOOGLE_CLIENT_ID ||
        !env.GOOGLE_CLIENT_SECRET ||
        (stripeKey && !env.STRIPE_WEBHOOK_SECRET)
      ))
    ) {
      const tier = production ? "production" : "staging";
      return new Response(`LidaShield ${tier} setup is incomplete.`, { status: 503 });
    }
    return env.LIDASHIELD_CONTAINER.getByName(production ? "production" : "staging").fetch(request);
  },
};
