# vpngw Helm chart

One gateway per release: a Deployment with one privileged replica, a
`LoadBalancer` Service for the VPN protocols and the mesh port, the portal
and the panel through an Ingress, `/data` on a PersistentVolumeClaim. What
Kubernetes must give the gateway, and what was checked on a cluster, is in
[docs/addressing.md](../../../docs/addressing.md#kubernetes).

## Install

```sh
kubectl create namespace vpngw
kubectl label namespace vpngw pod-security.kubernetes.io/enforce=privileged
kubectl -n vpngw create secret tls vpngw-tls --cert=tls.crt --key=tls.key
helm install vpngw oci://ghcr.io/crash-tech/charts/vpngw --version 0.3.10 \
  -n vpngw -f my-values.yaml
```

The chart is published for every release (the tag `v0.2.0` gives the chart
`0.2.0` for the image `crashntech/vpngw:v0.2.0`) and every version stays in
the registry; from a checkout, `helm install vpngw deploy/k8s/vpngw` does the
same. With Flux (or omni), an OCI `HelmRepository`:

```yaml
apiVersion: source.toolkit.fluxcd.io/v1
kind: HelmRepository
metadata: { name: vpngw }
spec:
  type: oci
  url: oci://ghcr.io/crash-tech/charts
```

and the release names `chart: vpngw` with its `version`: it moves to a new
release only when that changes.

with at least:

```yaml
config:
  PORTAL_HOSTNAME: portal.example.com   # the Ingress
  VPN_HOSTNAME: vpn.example.com         # the load balancer: another name
  OIDC_ISSUER: https://idp.example.com/application/o/vpn/
  OIDC_CLIENT_ID: vpngw
  ADMIN_GROUP: vpn-admins
  TRUSTED_PROXIES: 10.244.0.0/16        # the cluster's pod range
secrets:
  values:
    OIDC_CLIENT_SECRET: ...
tls:
  secretName: vpngw-tls                 # covers both names
service:                                # what your load balancer needs
  annotations: {}
```

Then point `VPN_HOSTNAME` at the address of the Service `vpngw` and sign
in at `https://PORTAL_HOSTNAME/admin/` as `EMERGENCY_USER` (`admin` by
default). The notes `helm install` prints say how to read the password the
chart made.

Keys, the overlay address, OpenVPN's CA and the daemons' configs are made by
the gateway itself and kept in `/data`; mesh links are added in the panel
(*Mesh → Add node*: the address to connect to is the load balancer's, not
the Ingress's) or declared with `TUNNEL_JOIN` / `TUNNEL_PEER_*`. *Settings →
Advanced → Export* gives the values set in the panel as a `.env`: its
settings go into `config`, its secrets into `secrets`.

## Values

| Value | Default | |
|---|---|---|
| `image.repository`, `image.tag` | `crashntech/vpngw`, the chart's `appVersion` | |
| `config` | `EMERGENCY_USER: admin`, `TRUSTED_PROXIES: 10.244.0.0/16` | settings, the names of the `.env`, into a ConfigMap. The chart adds `PORTAL_HTTP_LISTEN=:8080` and, with a certificate, `TLS_CERT_FILE` / `TLS_KEY_FILE`; a value here wins |
| `secrets.values` | `{}` | secret settings into a Secret the gateway reads as `<KEY>_FILE`. `EMERGENCY_PASS` not given: made by the chart and kept across upgrades |
| `secrets.existingSecret`, `secrets.keys` | none, `[EMERGENCY_PASS]` | your own Secret instead; `keys` names its keys that are settings |
| `tls.secretName` | none | a `kubernetes.io/tls` Secret for `VPN_HOSTNAME` and `PORTAL_HOSTNAME`, for the gateway and the Ingress; a renewed Secret is picked up without a restart |
| `tls.certManager.enabled`, `.issuerRef` | `false` | a cert-manager `Certificate` for both names instead (into `<release>-tls`) |
| `hostNetwork` | `false` | the pod in the node's network namespace (below) |
| `service.*` | `LoadBalancer`, `externalTrafficPolicy: Local` | `annotations`, `labels`, `loadBalancerClass`; `enabled: false` without it |
| `ingress.*` | on, nginx's annotations for live pages | `className`, `annotations`, `tlsSecretName` (default: the one of `tls`) |
| `persistence.*` | a 1Gi claim, kept on uninstall | `storageClass`, `size`, `existingClaim`, `hostPath` (a directory on the node), `enabled: false` (an `emptyDir`: a new node key at every start) |
| `extraEnv`, `resources`, `nodeSelector`, `tolerations`, `affinity`, `priorityClassName`, `podAnnotations`, `podLabels` | | as usual |

Neither `tls.secretName` nor `tls.certManager`: the gateway uses its own
certificate (in `/data`, Let's Encrypt with `ACME_ENABLED`, or a temporary
self-signed one) and the Ingress the controller's default.

OpenVPN listens on `OPENVPN_PORT` with `OPENVPN_PROTO` (1194/udp when not
set), and the Service and the pod open that port: set them in `config`, not
in the panel, or the Service keeps the old port. The chart refuses a port the
gateway uses for something else (443/tcp, 80/tcp, 8080/tcp; 443/udp, 500,
4500, 444/udp).

A change of `config` or `secrets.values` restarts the gateway. With
`helm template` (GitOps) the chart cannot read the cluster: set
`EMERGENCY_PASS` yourself, or it changes at every render.

The chart refuses an Ingress with `VPN_HOSTNAME` empty or equal to
`PORTAL_HOSTNAME`: the portal goes through the Ingress, the VPN through the
load balancer, so they need different names.

The Deployment sets `enableServiceLinks: false`: otherwise Kubernetes puts
variables of every Service in the namespace into the environment, and a
Service named like a setting (`openvpn` → `OPENVPN_PORT`) would set it.

## Pod network or host network

The pod network is enough for AnyConnect, OpenVPN, IKEv2 (NAT-T), the portal,
mesh links, exports with NAT, and for a gateway whose clients' addresses go
unchanged to a site outside the cluster (that site lists them in its
`ROUTED_SOURCES`).

Set `hostNetwork: true` when this gateway is the destination of routed
sources (`ROUTED_SOURCES`) or the gateway of routed hosts
(a `transit` network of `TUNNEL_EXPORTS`): the LAN router then sends those addresses to the
node the pod runs on (pin it with `nodeSelector`). The node's ports 80/tcp, 443/tcp,
443/udp, 500, 4500, OpenVPN's (1194/udp by default), 444 and 8080 must be free.

## Load balancers

TCP and UDP must share one address. With Cilium (LB IPAM, BGP control
plane):

```yaml
service:
  labels: {network.cilium.io/load-balancer.pool: <pool>}
  annotations: {lbipam.cilium.io/ips: <a fixed address>}
```

With MetalLB: `metallb.io/loadBalancerIPs` for a fixed address.

## Metrics

`/metrics` wants its token in the URL (see the main README). With the
Prometheus Operator, a ServiceMonitor on the `-portal` Service (plain HTTP
inside the cluster, so no Ingress logs the token):

```yaml
apiVersion: monitoring.coreos.com/v1
kind: ServiceMonitor
metadata: {name: vpngw, namespace: vpngw}
spec:
  selector: {matchLabels: {app.kubernetes.io/name: vpngw}}
  endpoints:
    - port: http
      path: /metrics
      params: {token: ["<the token>"]}
```

The token is the generated one (*Settings → Advanced → Metrics*), or set it
in `secrets.values` as `METRICS_TOKEN`.

## Diagnostics

The image has the usual network tools, for clusters where debug containers
are not allowed:

| | |
|---|---|
| Reachability, path, MTU | `ping`, `traceroute`, `tracepath`, `mtr` |
| Names | `dig`, `nslookup` |
| Ports, HTTP, TLS | `nc`, `curl`, `openssl s_client` |
| Traffic, connections | `tcpdump`, `conntrack`, `ss` |
| Throughput, interfaces | `iperf3`, `ethtool`, `ip` |

```sh
kubectl -n vpngw exec deploy/vpngw -- mtr -rwn -c 10 1.1.1.1
kubectl -n vpngw exec deploy/vpngw -- tcpdump -ni any 'tcp port 22'
kubectl -n vpngw exec deploy/vpngw -- conntrack -E -p tcp --orig-src 10.250.0.5
```

The gateway's own traffic does not go through the mesh. To check another
node's networks from the gateway, name the link's interface (`gp-<node>`, see
`ip -br link`):

```sh
kubectl -n vpngw exec deploy/vpngw -- ping -I gp-site2 -c 3 10.201.0.10
kubectl -n vpngw exec deploy/vpngw -- traceroute -i gp-site2 -n 10.201.0.10
kubectl -n vpngw exec deploy/vpngw -- curl --interface gp-site2 http://10.201.0.10/
```

## Checks

`make chart` lints the chart and renders it with each file in `ci/`.
