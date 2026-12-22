# vpngw in Kubernetes

An example for `kubectl apply -k`. The limits and requirements are in
[docs/addressing.md](../../docs/addressing.md#kubernetes).

| Directory | What it is |
|---|---|
| `base/` | the gateway in the pod network: Deployment (one replica, privileged), a `LoadBalancer` Service for the VPN protocols and the mesh port, the portal and the panel through an Ingress, `/data` on a PersistentVolumeClaim |
| `hostnetwork/` | a component that moves the pod into the node's network namespace |
| `lab/` | the test cluster of the project (Cilium with its BGP control plane) and its rollout script |

## Pod network or host network

The pod network is enough for AnyConnect, OpenVPN, IKEv2 (NAT-T), the portal,
mesh links, exports with NAT, and for a gateway whose clients' addresses go
unchanged to a site outside the cluster (that site lists them in its
`ROUTED_SOURCES`).

Use `hostNetwork` (add `components: [../hostnetwork]` to your overlay) when
this gateway is the destination of routed sources (`ROUTED_SOURCES`) or the
gateway of routed hosts (`TUNNEL_TRANSIT_SOURCES`): the LAN router then sends
those addresses to the node the pod runs on. The node's ports 443/tcp,
443/udp, 500, 4500, 1194, 444 and 8080 must be free.

## Use

1. Make an overlay with `resources: [<path>/deploy/k8s/base]` and set, in a
   `configMapGenerator` with `behavior: merge`, at least `VPN_HOSTNAME`,
   `PORTAL_HOSTNAME` (different names: the portal goes through the Ingress,
   the VPN through the load balancer), `OIDC_ISSUER`, `OIDC_CLIENT_ID`,
   `ADMIN_GROUP`, `EMERGENCY_USER`, and `TRUSTED_PROXIES` to the cluster's pod
   range. Patch the Ingress host to `PORTAL_HOSTNAME` and the image tag.
2. Make the Secrets:

   ```sh
   kubectl -n vpngw create secret generic vpngw-secrets \
     --from-literal=EMERGENCY_PASS=... --from-literal=OIDC_CLIENT_SECRET=...
   kubectl -n vpngw create secret tls vpngw-tls --cert=tls.crt --key=tls.key
   ```

   The certificate must cover both names. Any other secret setting
   (`MASTER_KEY`, `TUNNEL_JOIN`, `TUNNEL_PRIVATE_KEY`, ...) is another key of
   `vpngw-secrets` with its `<KEY>_FILE` set in the Deployment.
3. Give the `LoadBalancer` Service what your load balancer needs (with
   Cilium: the LB IPAM pool label, `lbipam.cilium.io/ips` for a fixed
   address, a BGP advertisement selecting it) and point `VPN_HOSTNAME` at
   its address.
4. `kubectl apply -k <overlay>`, then sign in at `https://PORTAL_HOSTNAME/admin/`.

Keys, the overlay address, OpenVPN's CA and the daemons' configs are made by
the gateway itself and kept in `/data`; mesh links are added in the panel
(*Mesh → Links*, join strings: the address to connect to is the
LoadBalancer Service's, not the Ingress's) or declared with `TUNNEL_JOIN` /
`TUNNEL_PEER_*`. *Settings → Advanced → Export* gives the values set in the
panel as a `.env`, ready for the ConfigMap and the Secret.

The Deployment sets `enableServiceLinks: false`: otherwise Kubernetes puts
variables of every Service in the namespace into the environment, and a
Service named like a setting (`openvpn` → `OPENVPN_PORT`) would set it.
