/**
 * GENERADO — no se edita a mano. La fuente son los JSON de `manifests/`.
 * Regenerar:  node scripts/build-manifests.mjs
 *
 * Van dentro del código y no se leen del disco a propósito: los consumen ~30 PWAs, varios
 * daemons y un ejecutable único. Un registro que hay que leer del disco no sirve para eso.
 */
export const MANIFESTS = Object.freeze({
  "dotrino": {
    "manifest": "dotrino",
    "seq": 51,
    "issued": "2026-11-08T20:55:05.000Z",
    "note": "Registro comun de compatibilidad del ecosistema. Se edita a mano en este repo y se consulta con @dotrino/roadmap. Rangos: ver @dotrino/compat/ranges (x.y.z, >= > <= <, «a - b», «*», o una lista que es un O).",
    "products": {
      "compat": {
        "repo": "imdotrino/dotrino-compat",
        "npm": "@dotrino/compat",
        "current": "0.5.1",
        "protocol": 1,
        "requires": {}
      },
      "env": {
        "repo": "imdotrino/dotrino-vault",
        "npm": "@dotrino/env",
        "current": "0.131.2",
        "protocol": 1,
        "requires": {
          "vault": ">=0.131.2"
        }
      },
      "identity": {
        "repo": "imdotrino/dotrino-identity",
        "npm": "@dotrino/identity",
        "current": "0.146.3",
        "protocol": 1,
        "requires": {
          "proxy-client": ">=0.20.0"
        }
      },
      "lobby": {
        "repo": "imdotrino/dotrino-lobby",
        "npm": "@dotrino/lobby",
        "current": "0.10.5",
        "protocol": 2,
        "requires": {
          "proxy-client": ">=0.22.0",
          "identity": ">=0.53.0"
        }
      },
      "messenger": {
        "repo": "imdotrino/dotrino-messenger",
        "current": "0.31.0",
        "protocol": 2,
        "requires": {
          "identity": ">=0.146.0",
          "proxy-client": ">=0.77.0",
          "store": ">=0.12.3",
          "proxy": "1.6.1+",
          "profile": ">=0.22.3"
        }
      },
      "messenger-android": {
        "repo": "imdotrino/dotrino-messenger",
        "current": "0.25.0",
        "protocol": 2,
        "requires": {
          "proxy": "1.1.0+",
          "native": ">=0.78.0"
        }
      },
      "messenger-ios": {
        "repo": "imdotrino/dotrino-messenger",
        "current": "0.22.0",
        "protocol": 2,
        "requires": {
          "proxy": "1.1.0+",
          "native": ">=0.78.0"
        }
      },
      "native": {
        "repo": "imdotrino/dotrino-native",
        "current": "0.79.1",
        "protocol": 1,
        "requires": {
          "vaultd": ">=0.200.0",
          "proxy": "1.6.0+"
        }
      },
      "messenger-extension": {
        "repo": "imdotrino/dotrino-messenger-extension",
        "current": "1.9.0",
        "protocol": 1,
        "requires": {
          "proxy": "1.1.0+"
        }
      },
      "temp": {
        "repo": "imdotrino/dotrino-temp",
        "current": "0.3.1",
        "protocol": 1,
        "requires": {
          "proxy-client": ">=0.54.0",
          "proxy": "1.6.1+",
          "identity": ">=0.143.1",
          "store": ">=0.12.3"
        }
      },
      "notes": {
        "repo": "imdotrino/dotrino-notes",
        "current": "0.3.0",
        "protocol": 1,
        "requires": {
          "identity": ">=0.138.0",
          "store": ">=0.14.3",
          "topbar": ">=0.17.3"
        }
      },
      "songbook": {
        "repo": "imdotrino/dotrino-songbook",
        "current": "0.1.30",
        "protocol": 1,
        "requires": {
          "identity": ">=0.144.1",
          "proxy-client": ">=0.56.0",
          "store": ">=0.14.3",
          "topbar": ">=0.19.2"
        }
      },
      "songbook-extension": {
        "repo": "imdotrino/dotrino-songbook",
        "current": "0.1.3",
        "protocol": 1,
        "requires": {
          "songbook": ">=0.1.14"
        }
      },
      "songbook-android": {
        "repo": "imdotrino/dotrino-songbook",
        "current": "0.1.13",
        "protocol": 1,
        "requires": {
          "proxy": "1.1.0+"
        }
      },
      "songbook-ios": {
        "repo": "imdotrino/dotrino-songbook",
        "current": "0.1.13",
        "protocol": 1,
        "requires": {
          "proxy": "1.1.0+"
        }
      },
      "notes-android": {
        "repo": "imdotrino/dotrino-notes",
        "current": "0.3.0",
        "protocol": 1,
        "requires": {
          "proxy": "1.1.0+"
        }
      },
      "notes-ios": {
        "repo": "imdotrino/dotrino-notes",
        "current": "0.3.0",
        "protocol": 1,
        "requires": {
          "proxy": "1.1.0+"
        }
      },
      "notifications": {
        "repo": "imdotrino/dotrino-notifications",
        "npm": "@dotrino/notifications",
        "current": "0.8.0",
        "protocol": 2,
        "requires": {
          "proxy-client": ">=0.20.0"
        }
      },
      "opaque": {
        "repo": "imdotrino/dotrino-opaque",
        "npm": "@dotrino/opaque",
        "current": "0.1.1",
        "protocol": 1,
        "requires": {}
      },
      "profile": {
        "repo": "imdotrino/dotrino-profile",
        "npm": "@dotrino/profile",
        "current": "0.22.3",
        "protocol": 1,
        "requires": {
          "identity": ">=0.33.0",
          "proxy-client": ">=0.44.0"
        }
      },
      "proxy": {
        "repo": "imdotrino/dotrino-proxy",
        "current": "1.16.4",
        "protocol": 3,
        "requires": {
          "vault": ">=0.131.7",
          "identity": ">=0.146.1",
          "proxy-client": ">=0.62.4",
          "content": "0.5.3+",
          "update": ">=0.9.0"
        }
      },
      "proxy-client": {
        "repo": "imdotrino/dotrino-proxy-client",
        "npm": "@dotrino/proxy-client",
        "current": "0.82.4",
        "protocol": 2,
        "requires": {
          "identity": ">=0.53.0",
          "proxy": "1.6.0+"
        }
      },
      "remote-agent": {
        "repo": "imdotrino/dotrino-remote-agent",
        "npm": "@dotrino/remote-agent",
        "current": "0.68.0",
        "protocol": 1,
        "requires": {
          "identity": ">=0.146.1",
          "vault": ">=0.131.2",
          "proxy-client": ">=0.76.0",
          "vaultd": ">=0.154.0",
          "compat": ">=0.5.0",
          "store": ">=0.15.2"
        }
      },
      "whatsapp": {
        "repo": "imdotrino/dotrino-whatsapp",
        "current": "0.1.2",
        "protocol": 1,
        "requires": {
          "remote-agent": ">=0.56.0",
          "messenger": ">=0.19.0",
          "vault": ">=0.129.0"
        }
      },
      "tunnel": {
        "repo": "imdotrino/dotrino-tunnel",
        "npm": "@dotrino/tunnel",
        "current": "0.5.7",
        "protocol": 2,
        "requires": {
          "identity": ">=0.127.0",
          "remote-agent": ">=0.30.0",
          "vault": ">=0.115.0",
          "proxy-client": ">=0.44.1",
          "store": ">=0.12.3",
          "update": ">=0.19.0"
        }
      },
      "terminal-agent": {
        "repo": "imdotrino/dotrino-terminal",
        "npm": "@dotrino/terminal-agent",
        "current": "0.78.1",
        "protocol": 2,
        "requires": {
          "remote-agent": ">=0.68.0",
          "identity": ">=0.146.1",
          "vault": ">=0.131.2",
          "proxy-client": ">=0.76.0",
          "update": ">=0.19.0",
          "vaultd": ">=0.142.0",
          "store": ">=0.15.2"
        }
      },
      "remote-desktop-agent": {
        "repo": "imdotrino/dotrino-remote-desktop",
        "npm": "@dotrino/remote-desktop-agent",
        "current": "0.11.1",
        "protocol": 1,
        "requires": {
          "remote-agent": ">=0.45.0",
          "proxy-client": ">=0.49.0",
          "identity": ">=0.139.0",
          "vault": ">=0.115.0",
          "update": ">=0.19.0"
        }
      },
      "remote-desktop-desktop": {
        "repo": "imdotrino/dotrino-remote-desktop",
        "current": "0.1.0",
        "protocol": 1,
        "requires": {
          "remote-desktop-agent": ">=0.7.0"
        }
      },
      "terminal-ios": {
        "repo": "imdotrino/dotrino-terminal",
        "current": "0.13.8",
        "protocol": 1,
        "requires": {
          "terminal-agent": ">=0.37.0"
        }
      },
      "terminal-android": {
        "repo": "imdotrino/dotrino-terminal",
        "current": "0.15.1",
        "protocol": 1,
        "requires": {
          "terminal-agent": ">=0.37.0"
        }
      },
      "terminal-desktop": {
        "repo": "imdotrino/dotrino-terminal",
        "current": "0.2.96",
        "protocol": 1,
        "requires": {
          "terminal-agent": ">=0.37.0"
        }
      },
      "ia-agent": {
        "repo": "imdotrino/dotrino-ia",
        "npm": "@dotrino/ia-agent",
        "deprecated": "2026-10-07: retired, replaced by terminal-agent (dotrino-terminal)",
        "current": "0.9.2",
        "protocol": 1,
        "requires": {
          "remote-agent": ">=0.24.0",
          "identity": ">=0.126.2",
          "vault": ">=0.87.0",
          "proxy-client": ">=0.42.1"
        }
      },
      "content": {
        "repo": "imdotrino/dotrino-content",
        "npm": "@dotrino/content",
        "current": "0.8.3",
        "protocol": 1,
        "requires": {
          "remote-agent": ">=0.45.0",
          "identity": ">=0.126.2",
          "vault": ">=0.115.0",
          "proxy-client": ">=0.42.1",
          "update": ">=0.19.0"
        }
      },
      "sealers": {
        "repo": "imdotrino/dotrino-sealers",
        "npm": "@dotrino/sealers",
        "current": "0.14.3",
        "protocol": 1,
        "requires": {
          "remote-agent": ">=0.45.0",
          "identity": ">=0.135.0",
          "vault": ">=0.115.0",
          "proxy-client": ">=0.45.3",
          "update": ">=0.19.0"
        }
      },
      "roadmap": {
        "repo": "imdotrino/dotrino-roadmap",
        "npm": "@dotrino/roadmap",
        "current": "0.4.105",
        "protocol": 1,
        "requires": {
          "compat": "0.4.0+"
        }
      },
      "store": {
        "repo": "imdotrino/dotrino-store",
        "npm": "@dotrino/store",
        "current": "0.15.2",
        "protocol": 1,
        "requires": {
          "identity": ">=0.91.0",
          "vaultd": ">=0.186.2"
        }
      },
      "theme": {
        "repo": "imdotrino/dotrino-theme",
        "npm": "@dotrino/theme",
        "current": "0.1.2",
        "protocol": 1,
        "requires": {}
      },
      "topbar": {
        "repo": "imdotrino/dotrino-topbar",
        "npm": "@dotrino/topbar",
        "current": "0.20.1",
        "protocol": 1,
        "requires": {
          "identity": ">=0.96.1",
          "theme": ">=0.1.0"
        }
      },
      "vault": {
        "repo": "imdotrino/dotrino-vault",
        "npm": "@dotrino/vault",
        "current": "0.131.7",
        "protocol": 1,
        "requires": {
          "vaultd": ">=0.105.0",
          "proxy-client": ">=0.62.4",
          "identity": ">=0.146.1",
          "opaque": ">=0.1.0",
          "compat": ">=0.5.0",
          "roadmap": ">=0.4.104",
          "passmanager": ">=0.19.2",
          "store": ">=0.15.2"
        }
      },
      "vaultd": {
        "repo": "imdotrino/dotrino-vault",
        "npm": "@dotrino/vaultd",
        "current": "0.207.5",
        "protocol": 1,
        "requires": {
          "identity": ">=0.146.1",
          "proxy-client": ">=0.82.4",
          "store": ">=0.15.2",
          "passmanager": ">=0.19.2",
          "compat": ">=0.5.0",
          "opaque": ">=0.1.0",
          "roadmap": ">=0.4.104",
          "remote-agent": ">=0.24.0",
          "update": ">=0.14.0"
        }
      },
      "verifier": {
        "repo": "imdotrino/dotrino-verifier",
        "npm": "@dotrino/verifier",
        "current": "0.4.0",
        "protocol": 1,
        "requires": {
          "identity": "0.87.0+"
        }
      },
      "passmanager": {
        "repo": "imdotrino/dotrino-passmanager",
        "npm": "@dotrino/passmanager",
        "current": "0.19.2",
        "protocol": 1,
        "requires": {
          "identity": ">=0.117.2",
          "proxy-client": ">=0.36.1"
        }
      },
      "passmanager-android": {
        "repo": "imdotrino/dotrino-passmanager",
        "current": "0.1.0",
        "protocol": 1,
        "requires": {
          "proxy": "1.1.0+",
          "vaultd": ">=0.160.2"
        }
      },
      "passmanager-ios": {
        "repo": "imdotrino/dotrino-passmanager",
        "current": "0.1.0",
        "protocol": 1,
        "requires": {
          "proxy": "1.1.0+",
          "vaultd": ">=0.125.0"
        }
      },
      "passmanager-extension": {
        "repo": "imdotrino/dotrino-passmanager",
        "current": "0.64.12",
        "protocol": 1,
        "requires": {
          "identity": ">=0.146.2",
          "proxy-client": ">=0.62.4",
          "vault": ">=0.131.0",
          "proxy": "1.1.0+",
          "vaultd": ">=0.207.0"
        }
      },
      "app": {
        "repo": "imdotrino/dotrino-app",
        "current": "0.4.33",
        "protocol": 1,
        "requires": {
          "proxy": "1.6.0+",
          "vaultd": ">=0.159.0",
          "identity": ">=0.117.2"
        }
      },
      "app-ios": {
        "repo": "imdotrino/dotrino-app",
        "current": "0.4.33",
        "protocol": 1,
        "requires": {
          "proxy": "1.6.0+",
          "vaultd": ">=0.159.0",
          "identity": ">=0.117.2"
        }
      },
      "social-bot": {
        "repo": "imdotrino/dotrino-social-bot",
        "current": "0.5.3",
        "protocol": 1,
        "requires": {
          "vault": ">=0.131.7",
          "identity": ">=0.146.1",
          "proxy-client": ">=0.62.4",
          "remote-agent": ">=0.66.0",
          "update": ">=0.12.1"
        }
      },
      "accounts": {
        "repo": "imdotrino/dotrino-accounts",
        "npm": null,
        "current": "0.8.3",
        "protocol": 1,
        "requires": {
          "identity": ">=0.146.1",
          "remote-agent": ">=0.66.0",
          "vault": ">=0.131.7",
          "pay": ">=0.2.0",
          "vaultd": ">=0.168.0",
          "update": ">=0.9.2"
        }
      },
      "ai": {
        "repo": "imdotrino/dotrino-ai",
        "npm": "@dotrino/ai",
        "current": "0.1.2",
        "protocol": 1,
        "requires": {}
      },
      "dictation": {
        "repo": "imdotrino/dotrino-dictation",
        "npm": "@dotrino/dictation",
        "current": "0.1.2",
        "protocol": 1,
        "requires": {}
      },
      "expenses-agent": {
        "repo": "imdotrino/dotrino-expenses-agent",
        "npm": "@dotrino/expenses-agent",
        "current": "0.3.4",
        "protocol": 1,
        "requires": {
          "remote-agent": ">=0.66.0",
          "vault": ">=0.131.7",
          "update": ">=0.19.0",
          "vaultd": ">=0.154.0"
        }
      },
      "pay": {
        "repo": "imdotrino/dotrino-pay",
        "npm": "@dotrino/pay",
        "current": "0.2.1",
        "protocol": 1,
        "requires": {}
      },
      "update": {
        "repo": "imdotrino/dotrino-update",
        "npm": "@dotrino/update",
        "current": "0.19.0",
        "protocol": 1,
        "requires": {}
      },
      "context": {
        "repo": "imdotrino/dotrino-context",
        "npm": "@dotrino/context",
        "current": "0.1.7",
        "protocol": 1,
        "requires": {
          "update": ">=0.19.0"
        }
      },
      "cards": {
        "repo": "imdotrino/dotrino-cards",
        "current": "0.1.0",
        "protocol": 1,
        "requires": {
          "identity": ">=0.140.1",
          "store": ">=0.14.3",
          "topbar": ">=0.17.3",
          "cards-engine": ">=0.1.0"
        }
      },
      "cards-engine": {
        "repo": "imdotrino/dotrino-cards",
        "npm": "@dotrino/cards",
        "current": "0.1.1",
        "protocol": 1,
        "requires": {}
      },
      "node": {
        "repo": "imdotrino/dotrino-node",
        "current": "0.4.4",
        "protocol": 1,
        "requires": {
          "proxy-client": ">=0.82.4",
          "vault": ">=0.131.7",
          "compat": ">=0.5.1"
        }
      },
      "tiktok-live": {
        "repo": "imdotrino/dotrino-tiktok-live",
        "current": "0.2.2",
        "protocol": 1,
        "requires": {
          "remote-agent": ">=0.65.1",
          "identity": ">=0.146.1",
          "proxy-client": ">=0.76.0",
          "reputation": ">=0.13.0",
          "verifier": ">=0.4.0",
          "vault": ">=0.131.2"
        }
      },
      "reputation": {
        "repo": "imdotrino/dotrino-reputation",
        "npm": "@dotrino/reputation",
        "current": "0.13.0",
        "protocol": 1,
        "requires": {
          "identity": ">=0.109.0"
        }
      },
      "names": {
        "repo": "imdotrino/dotrino-names",
        "npm": null,
        "current": "0.2.3",
        "protocol": 1,
        "requires": {
          "identity": ">=0.146.1",
          "remote-agent": ">=0.66.0",
          "vault": ">=0.131.7",
          "proxy-client": ">=0.62.4",
          "pay": ">=0.1.0",
          "verifier": ">=0.3.0",
          "update": ">=0.12.1"
        }
      }
    },
    "broken": [
      {
        "product": "node",
        "versions": "0.4.0",
        "why": "manda su firma de cuenta por el canal directo, y con el acta pesa más de 64 KiB: no llega y ninguna app usa el nodo",
        "fix": "sube a @dotrino/node 0.4.2"
      },
      {
        "product": "node",
        "versions": "0.4.1",
        "why": "salió con proxy-client 0.82.1: su firma va a la app dotrino-node y el proxio no se la da a la app que la pidió; ninguna app usa el nodo",
        "fix": "sube a @dotrino/node 0.4.2"
      },
      {
        "product": "proxy-client",
        "versions": "0.82.0",
        "why": "las partes de un envío que llegan unas por el canal directo y otras por el proxio no se rearman (lo dirigido al token no traía la llave del remitente) y pedir las que faltan da no-sender",
        "fix": "sube a @dotrino/proxy-client 0.82.2"
      },
      {
        "product": "proxy-client",
        "versions": "0.82.1",
        "why": "las partes de un envío que llegan unas por el canal directo y otras por el proxio no se rearman, y un nodo con esta versión manda su firma a otra app: no llega",
        "fix": "sube a @dotrino/proxy-client 0.82.2"
      },
      {
        "product": "store",
        "versions": "0.15.0",
        "why": "las tandas de sincronización con la bóveda (350 KB) crecen ×16/9 al salir y pasan de los 512 K caracteres que lleva el proxio desde 1.12.0: lo grande y los trozos de archivo no llegaban nunca a la bóveda",
        "fix": "sube a @dotrino/store 0.15.1"
      },
      {
        "product": "remote-agent",
        "versions": "0.23.1",
        "why": "el cliente no comprobaba que la máquina siguiera en el acta ni que quien firmaba el ack fuera la máquina pedida: abría sesión con una máquina quitada del acta (robada) o con otra llave de la cuenta que dijera ser esa máquina; y el agente no cerraba la sesión de quien salía del acta",
        "fix": "sube a @dotrino/remote-agent 0.24.0"
      },
      {
        "product": "remote-agent",
        "versions": "0.22.5",
        "why": "el cliente no comprobaba que la máquina siguiera en el acta ni que quien firmaba el ack fuera la máquina pedida: abría sesión con una máquina quitada del acta (robada) o con otra llave de la cuenta que dijera ser esa máquina; y el agente no cerraba la sesión de quien salía del acta",
        "fix": "sube a @dotrino/remote-agent 0.24.0"
      },
      {
        "product": "remote-agent",
        "versions": "0.22.4",
        "why": "el cliente no comprobaba que la máquina siguiera en el acta ni que quien firmaba el ack fuera la máquina pedida: abría sesión con una máquina quitada del acta (robada) o con otra llave de la cuenta que dijera ser esa máquina; y el agente no cerraba la sesión de quien salía del acta",
        "fix": "sube a @dotrino/remote-agent 0.24.0"
      },
      {
        "product": "remote-agent",
        "versions": "0.22.3",
        "why": "el cliente no comprobaba que la máquina siguiera en el acta ni que quien firmaba el ack fuera la máquina pedida: abría sesión con una máquina quitada del acta (robada) o con otra llave de la cuenta que dijera ser esa máquina; y el agente no cerraba la sesión de quien salía del acta",
        "fix": "sube a @dotrino/remote-agent 0.24.0"
      },
      {
        "product": "remote-agent",
        "versions": "0.22.2",
        "why": "el cliente no comprobaba que la máquina siguiera en el acta ni que quien firmaba el ack fuera la máquina pedida: abría sesión con una máquina quitada del acta (robada) o con otra llave de la cuenta que dijera ser esa máquina; y el agente no cerraba la sesión de quien salía del acta",
        "fix": "sube a @dotrino/remote-agent 0.24.0"
      },
      {
        "product": "remote-agent",
        "versions": "0.22.0",
        "why": "el cliente no comprobaba que la máquina siguiera en el acta ni que quien firmaba el ack fuera la máquina pedida: abría sesión con una máquina quitada del acta (robada) o con otra llave de la cuenta que dijera ser esa máquina; y el agente no cerraba la sesión de quien salía del acta",
        "fix": "sube a @dotrino/remote-agent 0.24.0"
      },
      {
        "product": "remote-agent",
        "versions": "0.20.1",
        "why": "el cliente no comprobaba que la máquina siguiera en el acta ni que quien firmaba el ack fuera la máquina pedida: abría sesión con una máquina quitada del acta (robada) o con otra llave de la cuenta que dijera ser esa máquina; y el agente no cerraba la sesión de quien salía del acta",
        "fix": "sube a @dotrino/remote-agent 0.24.0"
      },
      {
        "product": "terminal-agent",
        "versions": "0.49.1",
        "why": "no cerraba la consola abierta de un aparato que salía del acta o perdía sign (la conservaba mientras siguiera escribiendo), y como cliente de las otras máquinas se fiaba de su papel sin mirar el acta",
        "fix": "sube a @dotrino/terminal-agent 0.49.2 (se actualiza solo)"
      },
      {
        "product": "terminal-agent",
        "versions": "0.49.0",
        "why": "no cerraba la consola abierta de un aparato que salía del acta o perdía sign (la conservaba mientras siguiera escribiendo), y como cliente de las otras máquinas se fiaba de su papel sin mirar el acta",
        "fix": "sube a @dotrino/terminal-agent 0.49.2 (se actualiza solo)"
      },
      {
        "product": "passmanager-extension",
        "versions": "0.50.0",
        "why": "la página que pide una passkey decía ella misma de qué sitio era (rpId y origen salían del mensaje, no del remitente): un sitio cualquiera podía pedir la firma de la passkey de otro sitio guardada en Dotrino",
        "fix": "sube a la extensión 0.51.0 (se actualiza sola desde pass.dotrino.com/app)"
      },
      {
        "product": "passmanager-extension",
        "versions": "0.49.1",
        "why": "la página que pide una passkey decía ella misma de qué sitio era (rpId y origen salían del mensaje, no del remitente): un sitio cualquiera podía pedir la firma de la passkey de otro sitio guardada en Dotrino",
        "fix": "sube a la extensión 0.51.0 (se actualiza sola desde pass.dotrino.com/app)"
      },
      {
        "product": "passmanager-extension",
        "versions": "0.49.0",
        "why": "la página que pide una passkey decía ella misma de qué sitio era (rpId y origen salían del mensaje, no del remitente): un sitio cualquiera podía pedir la firma de la passkey de otro sitio guardada en Dotrino",
        "fix": "sube a la extensión 0.51.0 (se actualiza sola desde pass.dotrino.com/app)"
      },
      {
        "product": "passmanager-extension",
        "versions": "0.48.4",
        "why": "la página que pide una passkey decía ella misma de qué sitio era (rpId y origen salían del mensaje, no del remitente): un sitio cualquiera podía pedir la firma de la passkey de otro sitio guardada en Dotrino",
        "fix": "sube a la extensión 0.51.0 (se actualiza sola desde pass.dotrino.com/app)"
      },
      {
        "product": "terminal-agent",
        "versions": "0.46.4",
        "why": "manda la pantalla y el historial en trozos de 64 KB que sellados miden 122 KB: no caben en un mensaje del canal directo (64 KiB), el pilar los manda por el proxio y el trozo pequeño que sí va directo los adelanta; en el teléfono la pantalla queda a medio historial o pintada dos veces",
        "fix": "sube a @dotrino/terminal-agent 0.46.5"
      },
      {
        "product": "terminal-agent",
        "versions": "0.46.3",
        "why": "el mismo fallo que la 0.46.4 (trozos de 64 KB que no caben en el canal directo), y además el historial de la consola que se deja seguía saliendo tras cambiarse a otra",
        "fix": "sube a @dotrino/terminal-agent 0.46.5"
      },
      {
        "product": "store",
        "versions": "0.12.2",
        "why": "el mismo fallo que la 0.12.1 (salió sin el arreglo): cuando la bóveda rechaza el respaldo, el motivo (error.reason) llega vacío al estado y a la barra",
        "fix": "sube a @dotrino/store 0.12.3"
      },
      {
        "product": "store",
        "versions": "0.12.1",
        "why": "se publicó diciendo que el estado del respaldo lleva el motivo del rechazo (error.reason), y el cambio que lo hace llegar no iba dentro: el motivo llega vacío",
        "fix": "sube a @dotrino/store 0.12.3"
      },
      {
        "product": "terminal-agent",
        "versions": "0.19.0",
        "why": "salió a npm sin access.js (faltaba en files): dotrino-terminal no arranca (ERR_MODULE_NOT_FOUND) y la app de escritorio no ve perfiles",
        "fix": "sube a @dotrino/terminal-agent 0.19.1"
      },
      {
        "product": "terminal-agent",
        "versions": "0.16.0",
        "why": "el mismo fallo que la 0.15.x (salió sin el arreglo): un cambio de consola que falla (no-console) cierra la ventana, y una consola cerrada desde otra pantalla se lleva la ventana",
        "fix": "sube a @dotrino/terminal-agent 0.16.1"
      },
      {
        "product": "terminal-agent",
        "versions": "0.15.1",
        "why": "el cliente de la ventana trata como fatal que la consola pedida ya no exista (no-console): elegir en el panel una entrada caducada cierra la ventana; y si otra pantalla cierra la consola, la ventana se va sin forma de abrir otra",
        "fix": "sube a @dotrino/terminal-agent 0.16.1"
      },
      {
        "product": "terminal-agent",
        "versions": "0.15.0",
        "why": "el mismo fallo que la 0.15.1: un cambio de consola que falla (no-console) cierra la ventana, y una consola cerrada desde otra pantalla se lleva la ventana",
        "fix": "sube a @dotrino/terminal-agent 0.16.1"
      },
      {
        "product": "remote-agent",
        "versions": [
          "0.1.0",
          "0.2.0",
          "0.2.1",
          "0.3.0",
          "0.3.1",
          "0.3.2",
          "0.4.0",
          "0.4.1",
          "0.5.0",
          "0.5.1",
          "0.5.2",
          "0.5.3",
          "0.5.4",
          "0.6.0",
          "0.6.1",
          "0.6.2",
          "0.7.0",
          "0.7.1",
          "0.8.0",
          "0.9.0",
          "0.9.1",
          "0.9.2",
          "0.10.0",
          "0.11.0",
          "0.12.0",
          "0.12.1"
        ],
        "why": "el agente guardaba sin comprobar el acta que llegaba en vault.devices.result, de cualquier remitente, y esa acta decide quien abre sesion: alguien de fuera de la cuenta podia nombrarse miembro. Afecta a todo lo que arranca con startRemoteAgent (terminal, ia, content, sealers)",
        "fix": "sube a @dotrino/remote-agent 0.13.0 (terminal-agent 0.15.1, ia-agent 0.7.3, content 0.4.3, sealers 0.8.1). Si la ultima acta de la cuenta no la sello la boveda con la que se enrolo la maquina, hay que enrolarla de nuevo"
      },
      {
        "product": "terminal-agent",
        "versions": "0.14.0",
        "why": "cuando se va la pantalla que manda en el tamano de una consola, el tamano no pasa a otra (calculaba quien mandaba despues de quitarla), y la eleccion del tamano se borra al pasar a otra consola y volver",
        "fix": "sube a @dotrino/terminal-agent 0.15.0"
      },
      {
        "product": "vault",
        "versions": "<=0.33.2",
        "why": "es anterior al acta de perfil: al enrolar contesta «invalid cert: no-acta», que es verdad y no es la causa",
        "fix": "sube @dotrino/env y @dotrino/vault a la version de vaultd que corre"
      },
      {
        "product": "vault",
        "versions": "0.62.0",
        "why": "se publico declarando proxy-client >=0.17.0, y el identifyAs que usa nacio en 0.18.0: con 0.17.x muere con «client.identifyAs is not a function», que es un fallo mudo",
        "fix": "sube a @dotrino/vault 0.62.1, que ya pide >=0.18.0"
      },
      {
        "product": "store",
        "versions": [
          "0.8.0",
          "0.9.0"
        ],
        "why": "connect({ identity }) devuelve el singleton tal cual si ya existia: la moneda de <dotrino-support> lo abre SIN identidad al montarse y suele llegar antes que la app, asi que la app recibe un almacen sin setProfile y todo lo suyo va al espacio comun de todos los perfiles del aparato, sin ningun error. Ademas, una identidad sin perfil activo caia en silencio al espacio por defecto",
        "fix": "sube a @dotrino/store 0.10.0"
      },
      {
        "product": "store",
        "versions": "0.8.0",
        "why": "abrir el almacen es un saludo de un solo mensaje: el iframe manda `ready` al cargar y, si se pierde o la pagina tarda mas de 8 s, connect() falla; peor, la promesa rechazada se queda cacheada en el singleton, asi que el boton «Reintentar» que enseñan las apps devuelve el mismo error sin intentar nada y el almacen queda inservible hasta recargar",
        "fix": "sube a @dotrino/store 0.9.0"
      },
      {
        "product": "store",
        "versions": "0.7.0",
        "why": "soltar la boveda (vaultUnpair) borraba todos los hilos del perfil, igual que una expulsion; y desde 0.6.0 dejo de adoptar lo que guardo la version anterior a IndexedDB, asi que al actualizar se perdian los hilos en silencio",
        "fix": "sube a @dotrino/store 0.8.0"
      },
      {
        "product": "proxy-client",
        "versions": "0.18.2",
        "why": "el Service Worker del push se publicaba como sw/closer-click-push-sw.js mientras el README mandaba copiarlo como dotrino-push-sw.js: quien seguia el README importaba un 404, y eso deja el SW de Workbox VACIO (sin precache, sin offline y sin actualizarse), no solo sin push",
        "fix": "sube a @dotrino/proxy-client 0.19.0 y copia sw/dotrino-push-sw.js a public/"
      },
      {
        "product": "notifications",
        "versions": "0.3.0",
        "why": "el acuse de apertura salia con sendByPubkey, o sea EN CLARO: la url del contenido, su nombre y el apodo de quien lo abrio cruzaban el proxio tal cual. Y contra un 0.4.0 no se entiende: lo suyo llega sin sellar y el otro lo descarta, asi que el acuse no aparece y no hay error en ninguna de las dos puntas",
        "fix": "sube @dotrino/notifications a 0.4.0 y dale al cliente con que sellar (myEncPub + sealing), con @dotrino/proxy-client >=0.20.0"
      },
      {
        "product": "store",
        "versions": [
          "0.7.0",
          "0.8.0",
          "0.9.0",
          "0.10.0"
        ],
        "why": "con la boveda emparejada, el respaldo manda el almacen ENTERO en un mensaje (exportThreads/importThreads) y el proxio corta en 1 MB: pasado ese tamano deja de llegar, el error se traga en un catch vacio y el almacen sigue solo en el navegador sin avisar. Ademas, un borrado vuelve desde la boveda o desde otro aparato, y la boveda recortaba cada hilo a 1000 entradas",
        "fix": "sube a @dotrino/store 0.11.0 (y dotrino-vault 0.115.0 en la boveda)"
      },
      {
        "product": "identity",
        "versions": [
          "0.73.0",
          "0.73.1",
          "0.74.0",
          "0.74.1",
          "0.75.0",
          "0.76.0",
          "0.77.0",
          "0.78.0",
          "0.79.0",
          "0.80.0",
          "0.81.0",
          "0.82.0",
          "0.83.0",
          "0.83.1",
          "0.84.0",
          "0.85.0",
          "0.86.0",
          "0.86.1",
          "0.86.2",
          "0.87.0",
          "0.88.0",
          "0.89.0",
          "0.89.1",
          "0.90.0",
          "0.91.0"
        ],
        "why": "enrollDevice comparaba acta.profileId con la llave de la boveda al emparejar y al renovar, y eso solo es verdad en una cuenta que nacio en esa boveda: con una SEGUNDA boveda (multivault) o con una que adopto la cuenta, ningun aparato ni servicio puede emparejarse ni renovar por ella («the record is from a profile other than the one you saw»). Y no protegia: el acta no se verificaba. Ademas requestRenew guardaba el papel renovado sin comprobarlo",
        "fix": "sube a @dotrino/identity 0.92.0 (checkVaultReply)"
      },
      {
        "product": "vault",
        "versions": [
          "0.43.0",
          "0.44.0",
          "0.45.0",
          "0.45.1",
          "0.46.0",
          "0.47.0",
          "0.47.1",
          "0.48.0",
          "0.49.0",
          "0.49.1",
          "0.50.0",
          "0.51.0",
          "0.52.0",
          "0.53.0",
          "0.54.0",
          "0.60.1",
          "0.60.2",
          "0.60.3",
          "0.60.4",
          "0.61.0",
          "0.62.0",
          "0.62.1",
          "0.63.0"
        ],
        "why": "el enrolamiento de servicios (enrollWithVault) comparaba acta.profileId con la llave de la boveda al emparejar y al renovar, y eso solo es verdad en una cuenta que nacio en esa boveda: con una SEGUNDA boveda (multivault) o con una que adopto la cuenta, ningun aparato ni servicio puede emparejarse ni renovar por ella («the record is from a profile other than the one you saw»). Y no protegia: el acta no se verificaba; y al renovar se guardaba el papel sin verificar su firma",
        "fix": "sube a @dotrino/vault 0.64.0 (y @dotrino/env 0.64.0)"
      },
      {
        "product": "vaultd",
        "versions": [
          "0.73.0",
          "0.74.0",
          "0.75.0",
          "0.75.1",
          "0.76.0",
          "0.77.0",
          "0.78.0",
          "0.79.0",
          "0.80.0",
          "0.80.1",
          "0.80.2",
          "0.81.0",
          "0.82.0",
          "0.83.0",
          "0.84.0",
          "0.85.0",
          "0.86.0",
          "0.87.0",
          "0.88.0",
          "0.89.0",
          "0.90.0",
          "0.91.0",
          "0.92.0",
          "0.93.0",
          "0.93.1",
          "0.94.0",
          "0.94.1",
          "0.95.0",
          "0.96.0",
          "0.97.0",
          "0.98.0",
          "0.105.1",
          "0.105.2",
          "0.105.3",
          "0.106.0",
          "0.106.1",
          "0.106.2",
          "0.107.0",
          "0.107.1",
          "0.107.2",
          "0.108.0",
          "0.109.0",
          "0.111.0",
          "0.111.1",
          "0.112.0",
          "0.112.1",
          "0.113.0",
          "0.114.0",
          "0.115.0",
          "0.116.0",
          "0.117.0"
        ],
        "why": "trae @dotrino/identity 0.81.0 dentro: una boveda que hace `join` contra otra que no es la del genesis no puede entrar, y el cliente de referencia (src/client.js) comparaba acta.profileId con la llave de la boveda al emparejar y al renovar, y eso solo es verdad en una cuenta que nacio en esa boveda: con una SEGUNDA boveda (multivault) o con una que adopto la cuenta, ningun aparato ni servicio puede emparejarse ni renovar por ella («the record is from a profile other than the one you saw»). Y no protegia: el acta no se verificaba",
        "fix": "sube a @dotrino/vaultd 0.118.0"
      },
      {
        "product": "remote-agent",
        "versions": [
          "0.6.0",
          "0.6.1",
          "0.6.2",
          "0.7.0",
          "0.7.1",
          "0.8.0",
          "0.9.0",
          "0.9.1",
          "0.9.2"
        ],
        "why": "la renovacion del papel comparaba acta.profileId con la llave de la boveda al emparejar y al renovar, y eso solo es verdad en una cuenta que nacio en esa boveda: con una SEGUNDA boveda (multivault) o con una que adopto la cuenta, ningun aparato ni servicio puede emparejarse ni renovar por ella («the record is from a profile other than the one you saw»). Y no protegia: el acta no se verificaba: el agente no renueva nunca contra una segunda boveda, y los permisos que le cambies no le llegan",
        "fix": "sube a @dotrino/remote-agent 0.10.0"
      },
      {
        "product": "env",
        "versions": [
          "0.60.2",
          "0.60.3",
          "0.60.4",
          "0.61.0",
          "0.62.0",
          "0.62.1",
          "0.63.0"
        ],
        "why": "es un envoltorio de @dotrino/vault y pide ^0.6x.y, o sea que se queda en una version rota de vault: un servicio no puede emparejarse con una segunda boveda ni con una que adopto la cuenta, y al renovar guardaba el papel sin verificar su firma",
        "fix": "sube a @dotrino/env 0.64.0"
      },
      {
        "product": "env",
        "versions": [
          "0.33.2"
        ],
        "why": "pide @dotrino/vault ^0.33.2, que es anterior al acta de perfil: al enrolar contesta «invalid cert: no-acta», que es verdad y no es la causa",
        "fix": "sube a @dotrino/env 0.64.0"
      },
      {
        "product": "identity",
        "versions": [
          "0.96.0"
        ],
        "why": "core.js importa @dotrino/vault/login-client con el nombre escrito, y ese archivo lo empaqueta cada app: el build se cae con «Rollup failed to resolve import», sin llegar a ejecutar esa linea",
        "fix": "sube a @dotrino/identity 0.96.1, que pone el especificador en una variable"
      },
      {
        "product": "passmanager",
        "versions": [
          "0.12.0",
          "0.13.0",
          "0.14.0",
          "0.14.1",
          "0.15.0",
          "0.16.0"
        ],
        "why": "SealedResponder leía la llave de quien pregunta en meta.pubkey, que el cliente del proxio no pone (es meta.fromPubkey), y caía al token: la bóveda no sabía a quién sellar la respuesta y no contestaba; del otro lado se veía «nadie respondió a tiempo». Además tres códigos de error (NOT_ALLOWED, NOT_SEALED, UNKNOWN) no existían y esos errores cruzaban sin código",
        "fix": "sube a @dotrino/passmanager 0.17.0"
      },
      {
        "product": "vaultd",
        "versions": [
          "0.123.0",
          "0.123.1",
          "0.124.0",
          "0.124.1",
          "0.124.2"
        ],
        "why": "sirve las contraseñas selladas con @dotrino/passmanager 0.12.0-0.16.0: no le contesta a ningún aparato remoto que pida una contraseña (el gestor ve «nadie respondió a tiempo»)",
        "fix": "sube a @dotrino/vaultd 0.125.0"
      },
      {
        "product": "proxy",
        "versions": "1.4.2",
        "why": "el aviso de iOS llama a ringName(), que 1.4.2 renombró a RING: cada timbre por APNs falla y el iPhone no suena",
        "fix": "sube el proxio a 1.4.3"
      },
      {
        "product": "identity",
        "versions": "0.107.0",
        "why": "pone la marca de sobre de la cuenta (t: 'dotrino-cek') en encryptWithCek, que es genérica: marca como de la cuenta sobres de cajones, contraseñas y transporte que la cuenta no abre, y la bóveda pararía al volver a cerrarlos",
        "fix": "sube @dotrino/identity a 0.107.1"
      },
      {
        "product": "vaultd",
        "versions": "0.139.0",
        "why": "no migra los sobres de la cuenta anteriores a la marca ({ gen, iv, ct } a secas): tras una rotación, un aparato nuevo no los abre",
        "fix": "dotrino-vault update (vaultd 0.139.1)"
      },
      {
        "product": "vaultd",
        "versions": [
          "0.73.0",
          "0.74.0",
          "0.75.0",
          "0.75.1",
          "0.76.0",
          "0.77.0",
          "0.78.0",
          "0.79.0",
          "0.80.0",
          "0.80.1",
          "0.80.2",
          "0.81.0",
          "0.82.0",
          "0.83.0",
          "0.84.0",
          "0.85.0",
          "0.86.0",
          "0.87.0",
          "0.88.0",
          "0.89.0",
          "0.90.0",
          "0.91.0",
          "0.92.0",
          "0.93.0",
          "0.93.1",
          "0.94.0",
          "0.94.1",
          "0.95.0",
          "0.96.0",
          "0.97.0",
          "0.98.0",
          "0.105.1",
          "0.105.2",
          "0.105.3",
          "0.106.0",
          "0.106.1",
          "0.106.2",
          "0.107.0",
          "0.107.1",
          "0.107.2",
          "0.108.0",
          "0.109.0",
          "0.111.0",
          "0.111.1",
          "0.112.0",
          "0.112.1",
          "0.113.0",
          "0.114.0",
          "0.115.0",
          "0.116.0",
          "0.117.0",
          "0.118.0",
          "0.119.0",
          "0.121.0",
          "0.122.0",
          "0.123.0",
          "0.123.1",
          "0.124.0",
          "0.124.1",
          "0.124.2",
          "0.125.0",
          "0.126.0",
          "0.127.0",
          "0.128.0",
          "0.129.0",
          "0.129.1",
          "0.130.0",
          "0.131.0",
          "0.131.1",
          "0.131.2",
          "0.131.3",
          "0.131.4",
          "0.131.5",
          "0.131.6",
          "0.132.0",
          "0.133.0",
          "0.134.0",
          "0.135.0",
          "0.136.0",
          "0.137.0",
          "0.138.0",
          "0.139.0",
          "0.139.1"
        ],
        "why": "quitar o cambiar la contraseña del perfil cambiaba la llave del perfil sin volver a sellar la maestra: tras reiniciar, el perfil decía «desbloqueado» y no podía volver a firmar el acta (con 0.140.0 se recupera poniendo la misma contraseña de antes)",
        "fix": "sube a @dotrino/vaultd 0.140.0"
      },
      {
        "product": "messenger-extension",
        "versions": "1.9.0",
        "why": "no tiene UI propia: sus tres superficies son iframes a messenger.dotrino.com con ?embed=, y el soporte de ese modo (puente de identidad, espejo de conversaciones, cola de salida, aviso de DM) se quitó del messenger después de la 0.1.0; la PWA servida siempre es la última, así que el panel se inventa una cuenta en cada sitio y no recibe nada",
        "fix": "no hay versión que funcione: hay que elegir el camino del README de dotrino-messenger-extension (extensión autónoma con los pilares, o un modo embed del ecosistema)"
      },
      {
        "product": "proxy",
        "versions": "1.6.0",
        "why": "pasa a base64 los mensajes binarios para cruzar la malla, y una parte de 768 KB así pasa de la trama de 1 MB del otro nodo: el enlace se cae en cada reconexión al reenviarla y todo lo que va detrás entre los dos nodos se queda atascado",
        "fix": "websocket-proxy 1.6.1"
      },
      {
        "product": "proxy-client",
        "versions": "0.36.0",
        "why": "por token frena los bytes por lo recordado de la identidad (que puede ser de antes de que el otro se actualizara), y no solo por lo que dijo esa conexión en su saludo",
        "fix": "@dotrino/proxy-client 0.36.1"
      },
      {
        "product": "vaultd",
        "versions": [
          "0.160.0",
          "0.160.1"
        ],
        "why": "la bóveda recordaba el sí de aprobación por aparato: después de aprobar un borrado, o de leer una contraseña, ese aparato podía borrar o pisar una passkey sin que se pidiera nada ni le llegara aviso a nadie",
        "fix": "sube a @dotrino/vaultd 0.160.2"
      },
      {
        "product": "content",
        "versions": [
          "0.6.1",
          "0.6.2",
          "0.6.3",
          "0.6.4"
        ],
        "why": "el paquete no traía lib/cid.js, que lib/public.js importa: el node no arranca (ERR_MODULE_NOT_FOUND)",
        "fix": "sube a @dotrino/content 0.6.6"
      },
      {
        "product": "proxy-client",
        "versions": [
          "0.43.0",
          "0.44.0"
        ],
        "why": "el anuncio en la red local (mDNS) mantenía vivo el proceso: quien anunciaba una invitación sin cerrarla no terminaba nunca (las pruebas de la bóveda se colgaban en CI)",
        "fix": "sube a @dotrino/proxy-client 0.44.1"
      },
      {
        "product": "vaultd",
        "versions": [
          "0.121.0",
          "0.122.0",
          "0.123.0",
          "0.123.1",
          "0.124.0",
          "0.124.1",
          "0.124.2",
          "0.125.0",
          "0.126.0",
          "0.127.0",
          "0.128.0",
          "0.129.0",
          "0.129.1",
          "0.130.0",
          "0.131.0",
          "0.131.1",
          "0.131.2",
          "0.131.3",
          "0.131.4",
          "0.131.5",
          "0.131.6",
          "0.132.0",
          "0.133.0",
          "0.134.0",
          "0.135.0",
          "0.136.0",
          "0.137.0",
          "0.138.0",
          "0.139.0",
          "0.139.1",
          "0.140.0",
          "0.141.0",
          "0.141.1",
          "0.142.0",
          "0.143.0",
          "0.144.0",
          "0.145.0",
          "0.146.0",
          "0.147.0",
          "0.148.0",
          "0.148.1",
          "0.149.0",
          "0.150.0",
          "0.150.1",
          "0.151.0",
          "0.152.0",
          "0.153.0",
          "0.153.1",
          "0.153.2",
          "0.154.0",
          "0.154.1",
          "0.155.0",
          "0.156.0",
          "0.157.0",
          "0.158.0",
          "0.158.1",
          "0.159.0",
          "0.160.0",
          "0.160.1",
          "0.160.2",
          "0.160.3",
          "0.161.0",
          "0.162.0",
          "0.162.1",
          "0.162.2",
          "0.162.3",
          "0.163.0",
          "0.163.1",
          "0.163.2",
          "0.163.4",
          "0.164.0",
          "0.164.1",
          "0.165.0",
          "0.165.1",
          "0.165.3",
          "0.166.1",
          "0.166.2",
          "0.167.0",
          "0.167.1",
          "0.168.0",
          "0.169.0",
          "0.170.0",
          "0.171.0",
          "0.172.0",
          "0.172.1",
          "0.173.0",
          "0.174.1",
          "0.174.3",
          "0.174.4",
          "0.175.0",
          "0.175.1"
        ],
        "why": "«dotrino-vault logins add» creaba el aparato de usuario y contraseña sin llave de cifrado: entraba al acta sin encPub, no se le podía sellar nada, y cada pedido suyo de contraseñas tumbaba la bóveda",
        "fix": "sube a @dotrino/vaultd 0.175.2 y vuelve a crear el aparato (logins rm + logins add)"
      },
      {
        "product": "vault",
        "versions": [
          "0.91.0",
          "0.91.1",
          "0.92.0",
          "0.93.0",
          "0.93.1",
          "0.94.0",
          "0.95.0",
          "0.95.1",
          "0.96.0",
          "0.97.0",
          "0.98.0",
          "0.99.0",
          "0.100.0",
          "0.101.0",
          "0.102.1",
          "0.102.2",
          "0.103.0",
          "0.103.1"
        ],
        "why": "createPasswordLogin creaba el aparato de usuario y contraseña sin llave de cifrado (leía enc.publickey, que no existe)",
        "fix": "sube a @dotrino/vault 0.103.2"
      },
      {
        "product": "passmanager",
        "versions": [
          "0.10.1",
          "0.12.0",
          "0.13.0",
          "0.14.0",
          "0.14.1",
          "0.15.0",
          "0.16.0",
          "0.17.0",
          "0.18.0",
          "0.18.1",
          "0.18.2",
          "0.18.3",
          "0.18.4",
          "0.18.5"
        ],
        "why": "un pedido de contraseñas de un aparato sin llave de cifrado en el acta lanzaba no-encpub fuera del manejador del socket y cerraba el proceso de la bóveda",
        "fix": "sube a @dotrino/passmanager 0.18.6"
      },
      {
        "product": "tunnel",
        "versions": [
          "0.1.0",
          "0.1.1",
          "0.1.2",
          "0.1.3",
          "0.1.4",
          "0.1.5",
          "0.1.6",
          "0.1.7",
          "0.1.8"
        ],
        "why": "la llave de la URL la elegía cualquiera y el relay no pedía prueba: quien la supiera se conectaba como agente, echaba al legítimo y se quedaba con sus peticiones. El relay (2026-10-26) ya no las acepta",
        "fix": "sube a @dotrino/tunnel 0.2.0 y enrola cada túnel en tu bóveda (dotrino-tunnel enroll [--name n]); la dirección cambia"
      },
      {
        "product": "identity",
        "versions": "0.130.4",
        "why": "al adoptar un acta sellada por otra bóveda no guardaba la anterior en el historial: con dos bóvedas, un aparato atrasado no podía ponerse al día y se quedaba en su acta para siempre (2026-10-27, arreglado en identity 0.131.0/0.132.0, vaultd 0.183.1/0.184.0)",
        "fix": "sube a @dotrino/identity 0.132.0"
      },
      {
        "product": "identity",
        "versions": "0.130.5",
        "why": "al adoptar un acta sellada por otra bóveda no guardaba la anterior en el historial: con dos bóvedas, un aparato atrasado no podía ponerse al día y se quedaba en su acta para siempre (2026-10-27, arreglado en identity 0.131.0/0.132.0, vaultd 0.183.1/0.184.0)",
        "fix": "sube a @dotrino/identity 0.132.0"
      },
      {
        "product": "identity",
        "versions": "0.130.6",
        "why": "al adoptar un acta sellada por otra bóveda no guardaba la anterior en el historial: con dos bóvedas, un aparato atrasado no podía ponerse al día y se quedaba en su acta para siempre (2026-10-27, arreglado en identity 0.131.0/0.132.0, vaultd 0.183.1/0.184.0)",
        "fix": "sube a @dotrino/identity 0.132.0"
      },
      {
        "product": "vaultd",
        "versions": "0.182.0",
        "why": "al adoptar un acta sellada por otra bóveda no guardaba la anterior en el historial: con dos bóvedas, un aparato atrasado no podía ponerse al día y se quedaba en su acta para siempre (2026-10-27, arreglado en identity 0.131.0/0.132.0, vaultd 0.183.1/0.184.0)",
        "fix": "actualiza la bóveda a 0.184.0 (dotrino-vault update)"
      },
      {
        "product": "vaultd",
        "versions": "0.182.1",
        "why": "al adoptar un acta sellada por otra bóveda no guardaba la anterior en el historial: con dos bóvedas, un aparato atrasado no podía ponerse al día y se quedaba en su acta para siempre (2026-10-27, arreglado en identity 0.131.0/0.132.0, vaultd 0.183.1/0.184.0)",
        "fix": "actualiza la bóveda a 0.184.0 (dotrino-vault update)"
      },
      {
        "product": "vaultd",
        "versions": "0.182.2",
        "why": "al adoptar un acta sellada por otra bóveda no guardaba la anterior en el historial: con dos bóvedas, un aparato atrasado no podía ponerse al día y se quedaba en su acta para siempre (2026-10-27, arreglado en identity 0.131.0/0.132.0, vaultd 0.183.1/0.184.0)",
        "fix": "actualiza la bóveda a 0.184.0 (dotrino-vault update)"
      },
      {
        "product": "remote-agent",
        "versions": "0.39.2",
        "why": "un saludo fallido (unauthorized o sin respuesta) dejaba abierto su WebSocket con reconexión automática; el agente de terminal reintenta cada pocos segundos y el 2026-11-17 acumuló 380 conexiones al proxio, agotó las de nginx y nadie más pudo conectarse",
        "fix": "sube a @dotrino/remote-agent 0.40.1"
      },
      {
        "product": "remote-agent",
        "versions": "0.40.0",
        "why": "un saludo fallido (unauthorized o sin respuesta) dejaba abierto su WebSocket con reconexión automática; el agente de terminal reintenta cada pocos segundos y el 2026-11-17 acumuló 380 conexiones al proxio, agotó las de nginx y nadie más pudo conectarse",
        "fix": "sube a @dotrino/remote-agent 0.40.1"
      },
      {
        "product": "terminal-agent",
        "versions": "0.54.1",
        "why": "usa un @dotrino/remote-agent que deja abierto el WebSocket de cada saludo fallido: acumula conexiones al proxio hasta agotarlas (2026-11-17)",
        "fix": "sube a @dotrino/terminal-agent 0.56.1"
      },
      {
        "product": "terminal-agent",
        "versions": "0.55.0",
        "why": "usa un @dotrino/remote-agent que deja abierto el WebSocket de cada saludo fallido: acumula conexiones al proxio hasta agotarlas (2026-11-17)",
        "fix": "sube a @dotrino/terminal-agent 0.56.1"
      },
      {
        "product": "terminal-agent",
        "versions": "0.56.0",
        "why": "usa un @dotrino/remote-agent que deja abierto el WebSocket de cada saludo fallido: acumula conexiones al proxio hasta agotarlas (2026-11-17)",
        "fix": "sube a @dotrino/terminal-agent 0.56.1"
      },
      {
        "product": "update",
        "versions": "0.12.0",
        "why": "verifyNpmPackage buscaba la firma de sigstore con el nombre del tarball del registro y no con el de npm pack: con el espejo como único canal no la encontraba y no instalaba",
        "fix": "sube a @dotrino/update 0.12.1"
      },
      {
        "product": "content",
        "versions": "0.7.4",
        "why": "salió a npm sin su release de GitHub (el espejo falló antes de crearla): sin npm-integrity.json las piezas no pueden verificarla y no se actualizan a ella",
        "fix": "sube a @dotrino/content 0.7.5"
      },
      {
        "product": "terminal-agent",
        "versions": "0.56.2",
        "why": "salió a npm sin su release de GitHub (el espejo falló antes de crearla): sin npm-integrity.json las piezas no pueden verificarla y no se actualizan a ella",
        "fix": "sube a @dotrino/terminal-agent 0.56.3"
      },
      {
        "product": "tunnel",
        "versions": "0.5.4",
        "why": "salió a npm sin su release de GitHub (el espejo falló antes de crearla): sin npm-integrity.json las piezas no pueden verificarla y no se actualizan a ella",
        "fix": "sube a @dotrino/tunnel 0.5.5"
      },
      {
        "product": "remote-agent",
        "versions": "0.41.0",
        "why": "cuenta la maestra de la bóveda como uno de tus aparatos: le escribe un sobre que nadie abre y el proxio lo reparte, por duplicado, a los aparatos con papel",
        "fix": "sube a @dotrino/remote-agent 0.41.1"
      },
      {
        "product": "terminal-agent",
        "versions": "0.58.0",
        "why": "cuenta la maestra de la bóveda como uno de tus aparatos: le escribe un sobre que nadie abre y el proxio lo reparte, por duplicado, a los aparatos con papel (lo trae remote-agent 0.41.0)",
        "fix": "sube a @dotrino/terminal-agent 0.58.1"
      },
      {
        "product": "profile",
        "versions": "0.22.0",
        "why": "ownDevices cuenta la maestra de la bóveda como un aparato (sale un hilo sin nombre en el messenger)",
        "fix": "sube a @dotrino/profile 0.22.2"
      },
      {
        "product": "profile",
        "versions": "0.22.1",
        "why": "ownDevices cuenta la maestra de la bóveda como un aparato (sale un hilo sin nombre en el messenger)",
        "fix": "sube a @dotrino/profile 0.22.2"
      },
      {
        "product": "identity",
        "versions": "0.140.0",
        "why": "en un service worker (la extensión de contraseñas) encKeyId usaba import() dinámico: cada sobre salía sin destinatarios y la bóveda lo descartaba en silencio",
        "fix": "sube a @dotrino/identity 0.140.1"
      },
      {
        "product": "passmanager-extension",
        "versions": "0.64.0",
        "why": "lleva el núcleo de identity 0.140.0: ningún pedido de contraseñas llega a la bóveda (se queda en «esperando a tu bóveda»)",
        "fix": "sube a la extensión 0.64.1"
      },
      {
        "product": "vaultd",
        "versions": "0.199.0",
        "why": "con la ventana vieja del .deb (sin --tray) la lanzaba y relanzaba cada 30 s: la interfaz se abría sola",
        "fix": "sube a vaultd 0.199.3 (se actualiza sola)"
      },
      {
        "product": "vaultd",
        "versions": "0.199.1",
        "why": "el aviso del acta a una bóveda hermana atrasada pasaba de 1 MB: el proxio cerraba la conexión (1009) cada 5 min y nadie llegaba a la bóveda",
        "fix": "sube a vaultd 0.199.3 (se actualiza sola)"
      },
      {
        "product": "identity",
        "versions": "0.142.0",
        "why": "importa @dotrino/vault/drawer y @dotrino/vault/sealed por su nombre en vault/core.js y vault/remote.js, que las apps empaquetan sin @dotrino/vault: el build de la app se cae (Vite/esbuild no lo resuelven)",
        "fix": "sube a @dotrino/identity 0.143.1"
      },
      {
        "product": "identity",
        "versions": "0.142.1",
        "why": "importa @dotrino/vault/drawer y @dotrino/vault/sealed por su nombre en vault/core.js y vault/remote.js, que las apps empaquetan sin @dotrino/vault: el build de la app se cae (Vite/esbuild no lo resuelven)",
        "fix": "sube a @dotrino/identity 0.143.1"
      },
      {
        "product": "identity",
        "versions": "0.143.0",
        "why": "importa @dotrino/vault/drawer y @dotrino/vault/sealed por su nombre en vault/core.js y vault/remote.js, que las apps empaquetan sin @dotrino/vault: el build de la app se cae (Vite/esbuild no lo resuelven)",
        "fix": "sube a @dotrino/identity 0.143.1"
      },
      {
        "product": "vaultd",
        "versions": "0.202.0",
        "why": "con el proxio 1.12.0 (tope de ~832 KB por mensaje) el aviso del acta a las otras bóvedas de la cuenta (hasta 900 KB) se pierde sin error: una bóveda hermana se queda en un acta vieja y niega con «stale-record» los papeles nuevos (el cajón transport, la renovación)",
        "fix": "sube a vaultd 0.204.2"
      },
      {
        "product": "vaultd",
        "versions": "0.203.0",
        "why": "con el proxio 1.12.0 (tope de ~832 KB por mensaje) el aviso del acta a las otras bóvedas de la cuenta (hasta 900 KB) se pierde sin error: una bóveda hermana se queda en un acta vieja y niega con «stale-record» los papeles nuevos (el cajón transport, la renovación)",
        "fix": "sube a vaultd 0.204.2"
      },
      {
        "product": "vault",
        "versions": "0.125.0",
        "why": "con el proxio 1.12.0 (tope de ~832 KB por mensaje) el aviso del acta a las otras bóvedas de la cuenta (hasta 900 KB) se pierde sin error: una bóveda hermana se queda en un acta vieja y niega con «stale-record» los papeles nuevos (el cajón transport, la renovación)",
        "fix": "sube a @dotrino/vault 0.127.2"
      },
      {
        "product": "vault",
        "versions": "0.126.0",
        "why": "con el proxio 1.12.0 (tope de ~832 KB por mensaje) el aviso del acta a las otras bóvedas de la cuenta (hasta 900 KB) se pierde sin error: una bóveda hermana se queda en un acta vieja y niega con «stale-record» los papeles nuevos (el cajón transport, la renovación)",
        "fix": "sube a @dotrino/vault 0.127.2"
      },
      {
        "product": "vaultd",
        "versions": "0.204.1",
        "why": "la puerta tira sin avisar el aviso de acta de una selladora que el acta propia no conoce: una bóveda atrasada en la que cambió quién sella no se pone al día y niega con «stale-record» los papeles nuevos",
        "fix": "sube a vaultd 0.204.2"
      },
      {
        "product": "vault",
        "versions": "0.127.1",
        "why": "la puerta tira sin avisar el aviso de acta de una selladora que el acta propia no conoce: una bóveda atrasada en la que cambió quién sella no se pone al día y niega con «stale-record» los papeles nuevos",
        "fix": "sube a @dotrino/vault 0.127.2"
      },
      {
        "product": "remote-agent",
        "versions": "0.53.0",
        "why": "el perfil propio (own-profile) empareja con el papel en vault:read: el agente rechaza el saludo del aparato recién admitido (unauthorized: scope)",
        "fix": "sube a @dotrino/remote-agent 0.53.1"
      },
      {
        "product": "proxy-client",
        "versions": [
          "0.62.0",
          "0.62.1",
          "0.62.2",
          "0.62.3"
        ],
        "why": "un canal del socket local que terminaba de saludar después de close() quedaba vivo en un cliente cerrado y se tragaba lo que le mandaban (la bóveda alojada perdía los cajones de su hermana); 0.62.3 además soltaba el saludo y un proceso que esperaba la respuesta terminaba antes",
        "fix": "sube a @dotrino/proxy-client 0.62.4"
      },
      {
        "product": "native",
        "versions": [
          "0.10.0",
          "0.11.0",
          "0.11.1",
          "0.11.2",
          "0.12.0",
          "0.12.1",
          "0.13.0",
          "0.13.1",
          "0.14.0",
          "0.15.0",
          "0.15.1",
          "0.15.2",
          "0.15.3",
          "0.15.4",
          "0.15.5",
          "0.15.6",
          "0.16.0",
          "0.16.1",
          "0.17.0",
          "0.17.1",
          "0.17.2",
          "0.18.0",
          "0.18.1",
          "0.18.2",
          "0.18.3",
          "0.19.0",
          "0.19.1",
          "0.20.0",
          "0.21.0",
          "0.22.0",
          "0.23.0",
          "0.23.1",
          "0.24.0",
          "0.25.0",
          "0.26.0",
          "0.27.0",
          "0.28.0",
          "0.28.1",
          "0.29.0",
          "0.29.1",
          "0.30.0",
          "0.30.1",
          "0.30.2",
          "0.31.0",
          "0.32.0",
          "0.33.0",
          "0.33.1",
          "0.33.2",
          "0.33.3",
          "0.33.4",
          "0.34.0",
          "0.34.1",
          "0.35.0",
          "0.35.1",
          "0.35.2",
          "0.36.0",
          "0.37.0",
          "0.37.1",
          "0.37.2",
          "0.37.3",
          "0.38.0",
          "0.39.0",
          "0.40.0",
          "0.40.1",
          "0.41.0",
          "0.41.1",
          "0.42.0",
          "0.43.0",
          "0.44.0",
          "0.44.1",
          "0.45.0",
          "0.46.0",
          "0.46.1",
          "0.47.0",
          "0.48.0",
          "0.49.0",
          "0.50.0",
          "0.51.0",
          "0.52.0",
          "0.52.1",
          "0.52.2",
          "0.52.3",
          "0.52.4",
          "0.53.0",
          "0.53.1",
          "0.53.2",
          "0.54.0",
          "0.54.1",
          "0.54.2",
          "0.55.0",
          "0.56.0",
          "0.57.0",
          "0.58.0",
          "0.59.0",
          "0.60.0",
          "0.61.0",
          "0.62.0",
          "0.63.0",
          "0.64.0",
          "0.65.0",
          "0.66.0",
          "0.67.0",
          "0.67.1"
        ],
        "why": "en Android el camino directo bloqueaba al que llamaba: isOpen/route/sendBinary esperaban al hilo de Bluetooth o a libwebrtc (dc.send, getStats), y los envíos desde el hilo principal congelaban la app mientras negociaba (Messenger al abrir un chat, Terminal al cambiar de consola)",
        "fix": "sube a dotrino-native 0.68.0"
      },
      {
        "product": "messenger-android",
        "versions": "0.21.0",
        "why": "mientras llega un archivo rehace la pantalla entera con cada tanto por ciento: el campo de escribir pierde el foco y el teclado, y no se puede escribir",
        "fix": "sube a la 0.22.0"
      },
      {
        "product": "vaultd",
        "versions": [
          "0.204.0",
          "0.204.1",
          "0.204.2",
          "0.205.0",
          "0.205.1",
          "0.206.0",
          "0.206.1",
          "0.206.2",
          "0.206.3",
          "0.207.0"
        ],
        "why": "una página del respaldo de las apps pasa, ya cifrada, del tope de la propia respuesta: con más de 400 KB que bajar la bóveda contesta «reply too big» y no se sincroniza nada (Cancionero con 350 canciones, 2026-12-14)",
        "fix": "sube a vaultd 0.207.1 (se actualiza sola)"
      },
      {
        "product": "vault",
        "versions": [
          "0.127.0",
          "0.127.1",
          "0.127.2",
          "0.128.0",
          "0.128.1",
          "0.130.0",
          "0.130.1",
          "0.130.2",
          "0.131.0"
        ],
        "why": "una página del respaldo de las apps pasa, ya cifrada, del tope de la propia respuesta: con más de 400 KB que bajar la bóveda contesta «reply too big» y no se sincroniza nada (Cancionero con 350 canciones, 2026-12-14)",
        "fix": "sube a @dotrino/vault 0.131.1"
      },
      {
        "product": "terminal-agent",
        "versions": [
          "0.56.3",
          "0.56.4",
          "0.56.5",
          "0.56.6",
          "0.57.0",
          "0.58.0",
          "0.58.1",
          "0.58.2",
          "0.58.3",
          "0.58.4",
          "0.58.6",
          "0.59.0",
          "0.60.0",
          "0.60.1",
          "0.60.2",
          "0.61.0",
          "0.62.0",
          "0.63.0",
          "0.63.1",
          "0.64.0",
          "0.64.1",
          "0.65.0",
          "0.66.0",
          "0.67.0",
          "0.67.1",
          "0.67.2",
          "0.67.3",
          "0.67.5",
          "0.68.0",
          "0.69.0",
          "0.70.0",
          "0.71.0",
          "0.72.0"
        ],
        "why": "desde el 2026-12-15 la bóveda no acepta peticiones en claro, y los ganchos de actualización no pasaban el acta del enlace (no-vault-key): el aviso de actualización falla al arrancar y, con @dotrino/vault < 0.131.2, la espera que queda armada tumba el proceso a los 30 s con todas sus consolas",
        "fix": "sube a @dotrino/terminal-agent 0.72.1"
      },
      {
        "product": "remote-agent",
        "versions": [
          "0.40.0",
          "0.40.1",
          "0.40.2",
          "0.40.3",
          "0.41.0",
          "0.41.1",
          "0.41.2",
          "0.42.0",
          "0.43.0",
          "0.43.1",
          "0.44.0",
          "0.45.0",
          "0.46.0",
          "0.47.0",
          "0.48.0",
          "0.49.0",
          "0.50.0",
          "0.51.0",
          "0.51.1",
          "0.52.0",
          "0.53.0",
          "0.53.1",
          "0.54.0",
          "0.55.0",
          "0.56.0",
          "0.57.0",
          "0.58.0"
        ],
        "why": "desde el 2026-12-15 la bóveda no acepta peticiones en claro, y los ganchos de actualización no pasaban el acta del enlace (no-vault-key): el aviso de actualización falla al arrancar y, con @dotrino/vault < 0.131.2, la espera que queda armada tumba el proceso a los 30 s con todas sus consolas",
        "fix": "sube a @dotrino/remote-agent 0.58.1 (con @dotrino/vault 0.131.2)"
      }
    ]
  }
})
