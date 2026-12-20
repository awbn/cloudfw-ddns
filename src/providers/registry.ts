import { FirewallProvider, ProviderRegistration } from "./types";
import { DigitalOceanProvider } from "./digitalocean";
import { HetznerProvider } from "./hetzner";
import { UpCloudProvider } from "./upcloud";

/**
 * The single source of truth for supported providers. Add a new provider by
 * appending one entry here; the lookup table is derived from it
 * automatically.
 */
const registrations: ProviderRegistration[] = [
  { name: "digitalocean", aliases: ["do"], provider: new DigitalOceanProvider() },
  { name: "hetzner", aliases: ["hz"], provider: new HetznerProvider() },
  { name: "upcloud", aliases: ["uc"], provider: new UpCloudProvider() },
];

const byName = new Map<string, ProviderRegistration>();
for (const registration of registrations) {
  for (const key of [registration.name, ...registration.aliases]) {
    byName.set(key.toLowerCase(), registration);
  }
}

export function getProvider(name: string): FirewallProvider | undefined {
  return byName.get(name.toLowerCase())?.provider;
}

/** A provider's own name for any of its names or aliases ("do" → "digitalocean"). */
export function getCanonicalProviderName(name: string): string | undefined {
  return byName.get(name.toLowerCase())?.name;
}
