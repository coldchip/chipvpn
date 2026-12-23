#define _GNU_SOURCE

#include <stdio.h>
#include <string.h>
#include <sched.h>
#include <stdlib.h>
#include "log.h"
#include "peer.h"
#include "device.h"
#include "config.h"
#include "base64.h"
#include "util.h"

int section = 0;

/*
 * the open peer section collects its lines in peer_config, and they take effect once it has its public key: at the
 * end of each command, at the next section and before remove:, replay: and valid:. so a config file adds each peer in
 * one go, and the lines the ipc server sends one per command still take effect as they arrive.
 */
static chipvpn_peer_config_t peer_config;
/* a peer section is open, it has its public key, and it collected lines that haven't taken effect */
static bool peer_open;
static bool peer_keyed;
static bool peer_pending;
/* the section added or updated its peer, so its later lines only update that peer */
static bool peer_applied;

/* forget the lines the open peer section collected, its public key stays */
static void chipvpn_config_reset_peer(void) {
	free(peer_config.allowedips);
	free(peer_config.inbound);
	free(peer_config.outbound);

	uint8_t public[CURVE25519_KEY_SIZE];
	memcpy(public, peer_config.public, sizeof(public));
	chipvpn_secure_zero(&peer_config, sizeof(peer_config));
	memcpy(peer_config.public, public, sizeof(public));

	peer_pending = false;
}

static void chipvpn_config_close_peer(void) {
	chipvpn_config_reset_peer();
	chipvpn_secure_zero(peer_config.public, sizeof(peer_config.public));

	peer_open    = false;
	peer_keyed   = false;
	peer_applied = false;
}

/* add or update the peer of the open section with the lines it collected, false when that fails */
static bool chipvpn_config_apply_peer(chipvpn_t *vpn) {
	if(!peer_open || !peer_keyed || !peer_pending) {
		return true;
	}

	/* the peer was removed after the section added it, so its later lines have no peer to go to */
	if(peer_applied && !chipvpn_device_lookup_peer_by_pubkey(&vpn->device, peer_config.public)) {
		LOG_WARN("the peer of the open section is gone, ignoring its lines");
		chipvpn_config_close_peer();
		return true;
	}

	if(!chipvpn_device_add_peer(&vpn->device, &peer_config)) {
		LOG_FATAL("failed to add peer");
		chipvpn_config_close_peer();
		return false;
	}

	peer_applied = true;
	chipvpn_config_reset_peer();
	return true;
}

/* close the open peer section, one that never got a public key is dropped */
static bool chipvpn_config_end_peer(chipvpn_t *vpn) {
	if(peer_open && !peer_keyed && peer_pending) {
		LOG_WARN("peer section without a public key, ignoring it");
	}

	bool success = chipvpn_config_apply_peer(vpn);
	chipvpn_config_close_peer();
	return success;
}

/* append to a network list of peer_config, the list doubles whenever its size reaches a power of two */
static bool chipvpn_config_append(chipvpn_address_t **list, size_t *size, const chipvpn_address_t *network) {
	if((*size & (*size - 1)) == 0) {
		chipvpn_address_t *grown = realloc(*list, (*size ? *size * 2 : 1) * sizeof(**list));
		if(!grown) {
			return false;
		}
		*list = grown;
	}

	(*list)[(*size)++] = *network;
	return true;
}

/* parse a network written as address/prefix or [address]/prefix into a network list of peer_config */
static bool chipvpn_config_peer_network(const char *name, const char *value, chipvpn_address_t **list, size_t *size) {
	char address[128];
	int prefix;
	if(sscanf(value, "[%45[^]]]/%i", address, &prefix) != 2 && sscanf(value, "%45[^/]/%i", address, &prefix) != 2) {
		LOG_FATAL("failed to parse peer %s [%s]", name, value);
		return false;
	}

	chipvpn_address_t network = {0};
	if(!chipvpn_address_set_ip(&network, address)) {
		LOG_FATAL("invalid peer %s address [%s]", name, address);
		return false;
	}

	if(prefix < 0 || prefix > (network.type == CHIPVPN_ADDRESS_IPV4 ? 32 : 128)) {
		LOG_FATAL("invalid peer %s prefix [%i] for [%s]", name, prefix, address);
		return false;
	}

	network.prefix = (uint8_t)prefix;
	if(!chipvpn_config_append(list, size, &network)) {
		LOG_FATAL("failed to add peer %s [%s]/%i", name, address, prefix);
		return false;
	}
	return true;
}

/* collect one line of the open peer section, false when it is invalid */
static bool chipvpn_config_peer_line(chipvpn_t *vpn, const char *key, const char *value) {
	if(strcmp(key, "ephemeral") == 0) {
		peer_config.ephemeral = true;
		return true;
	}

	if(strcmp(key, "address") == 0) {
		char address[128];
		int port;
		if(sscanf(value, "[%45[^]]]:%i", address, &port) != 2 && sscanf(value, "%45[^:]:%i", address, &port) != 2) {
			LOG_FATAL("failed to parse peer address [%s]", value);
			return false;
		}

		if(port < 0 || port > 65535) {
			LOG_FATAL("invalid peer port [%i]", port);
			return false;
		}

		chipvpn_address_t endpoint = {0};
		if(!chipvpn_address_set_ip(&endpoint, address)) {
			LOG_FATAL("failed to set peer endpoint [%s]:%i", address, port);
			return false;
		}

		endpoint.port        = (uint16_t)port;
		peer_config.endpoint = endpoint;
		return true;
	}

	if(strcmp(key, "allow") == 0) {
		return chipvpn_config_peer_network("allow", value, &peer_config.allowedips, &peer_config.allowedips_size);
	}

	if(strcmp(key, "inbound") == 0) {
		return chipvpn_config_peer_network("inbound", value, &peer_config.inbound, &peer_config.inbound_size);
	}

	if(strcmp(key, "outbound") == 0) {
		return chipvpn_config_peer_network("outbound", value, &peer_config.outbound, &peer_config.outbound_size);
	}

	if(strcmp(key, "public") == 0) {
		char key_b64[1024];
		if(sscanf(value, "%1023s", key_b64) != 1) {
			LOG_FATAL("failed to parse peer public key");
			return false;
		}

		/* 44 characters without padding decode to 33 bytes, and an all zero key stands for none */
		static const uint8_t none[CURVE25519_KEY_SIZE] = {0};
		uint8_t key32[CURVE25519_KEY_SIZE + 1];
		if(strlen(key_b64) != 44 || b64_decode((const uint8_t*)key_b64, 44, key32) != CURVE25519_KEY_SIZE || memcmp(key32, none, sizeof(none)) == 0) {
			LOG_FATAL("invalid peer public key [%s]", key_b64);
			return false;
		}

		/* a section names one peer */
		if(peer_keyed && memcmp(peer_config.public, key32, sizeof(peer_config.public)) != 0) {
			LOG_FATAL("peer section already has another public key than [%s]", key_b64);
			return false;
		}

		/* a public key names one peer, so a section with the key of an existing peer updates that one */
		if(!peer_keyed && chipvpn_device_lookup_peer_by_pubkey(&vpn->device, key32)) {
			LOG_INFO("updating peer [%s]", key_b64);
		}

		memcpy(peer_config.public, key32, sizeof(peer_config.public));
		peer_keyed = true;
		return true;
	}

	if(strcmp(key, "psk") == 0) {
		char key_b64[1024];
		if(sscanf(value, "%1023s", key_b64) != 1) {
			LOG_FATAL("failed to parse peer psk");
			return false;
		}

		/* 44 characters without padding decode to 33 bytes */
		uint8_t psk[BLAKE2S_HASH_SIZE + 1];
		if(strlen(key_b64) != 44 || b64_decode((const uint8_t*)key_b64, 44, psk) != BLAKE2S_HASH_SIZE) {
			LOG_FATAL("invalid peer psk");
			return false;
		}

		memcpy(peer_config.psk, psk, sizeof(peer_config.psk));
		peer_config.psk_set = true;
		chipvpn_secure_zero(psk, sizeof(psk));
		return true;
	}

	if(strcmp(key, "keepalive") == 0) {
		int keepalive;
		if(sscanf(value, "%i", &keepalive) != 1 || keepalive < 0 || keepalive > 65535) {
			LOG_FATAL("failed to parse peer keepalive [%s]", value);
			return false;
		}

		peer_config.keepalive     = (uint32_t)keepalive * 1000U;
		peer_config.keepalive_set = true;
		return true;
	}

	LOG_WARN("unknown peer config key [%s], ignoring", key);
	return true;
}

void chipvpn_config_command(chipvpn_t *vpn, const char *command) {
	char line[8192];
	while(chipvpn_sgets(line, sizeof(line), (const char **)&command)) {
		line[strcspn(line, "\r\n")] = 0;
		if(line[0] == '\0') {
			continue;
		}

		char key[128];
		char value[4096];
		if(sscanf(line, "%24[^:]:%2048[^\n]", key, value) != 2) {
			LOG_FATAL("failed to parse config entry [%s]", line);
			chipvpn_config_close_peer();
			return;
		}

		if(strcmp(key, "section") == 0) {
			if(!chipvpn_config_end_peer(vpn)) {
				return;
			}

			if(strcmp(value, "device") == 0) {
				section = COMMAND_DEVICE_SECTION;
				continue;
			}

			if(strcmp(value, "peer") == 0) {
				section   = COMMAND_PEER_SECTION;
				peer_open = true;
				continue;
			}

			LOG_WARN("unknown section [%s], ignoring", value);
			continue;
		}

		if(strcmp(key, "remove") == 0) {
			if(!chipvpn_config_apply_peer(vpn)) {
				return;
			}

			char key_b64[1024];
			if(sscanf(value, "%1023s", key_b64) != 1) {
				LOG_FATAL("failed to parse remove key [%s]", value);
				return;
			}

			if(strlen(key_b64) != 44) {
				LOG_FATAL("public key must have the length of 44");
				return;
			}

			uint8_t key32[CURVE25519_KEY_SIZE];
			if(b64_decode((const uint8_t*)key_b64, strlen(key_b64), key32) != CURVE25519_KEY_SIZE) {
				LOG_FATAL("invalid base64 public key for remove [%s]", key_b64);
				return;
			}

			chipvpn_peer_t *peer = chipvpn_device_lookup_peer_by_pubkey(&vpn->device, key32);
			if(!peer) {
				LOG_WARN("peer not found for remove [%s]", key_b64);
				continue;
			}

			chipvpn_device_remove_peer(&vpn->device, peer);
			chipvpn_peer_free(peer);
			continue;
		}

		if(strcmp(key, "replay") == 0) {
			if(!chipvpn_config_apply_peer(vpn)) {
				return;
			}

			size_t len = strlen(value);
			if(len != b64e_size(sizeof(chipvpn_auth_replay_t))) {
				LOG_WARN("invalid auth payload length [%zu]", len);
				continue;
			}

			chipvpn_auth_replay_t payload;
			if(b64_decode((const uint8_t *)value, len, (uint8_t *)&payload) != sizeof(payload)) {
				LOG_WARN("failed to decode auth payload");
				continue;
			}

			chipvpn_queue_entry_t *entry = chipvpn_queue_push_acquire(&vpn->udp.rx_queue);
			if(!entry) {
				LOG_WARN("udp rx queue full, dropping replayed auth");
				continue;
			}

			entry->address = payload.address;
			entry->size    = sizeof(payload.packet);
			memcpy(entry->buffer, &payload.packet, sizeof(payload.packet));
			chipvpn_queue_push_commit(&vpn->udp.rx_queue);
			continue;
		}

		if(strcmp(key, "valid") == 0) {
			if(!chipvpn_config_apply_peer(vpn)) {
				return;
			}

			char key_b64[1024];
			if(sscanf(value, "%1023s", key_b64) != 1) {
				LOG_FATAL("failed to parse confirmation key [%s]", value);
				return;
			}

			if(strlen(key_b64) != 44) {
				LOG_FATAL("public key must have the length of 44");
				return;
			}

			uint8_t key32[CURVE25519_KEY_SIZE];
			if(b64_decode((const uint8_t*)key_b64, strlen(key_b64), key32) != CURVE25519_KEY_SIZE) {
				LOG_FATAL("invalid base64 public key for confirmation [%s]", key_b64);
				return;
			}

			chipvpn_peer_t *peer = chipvpn_device_lookup_peer_by_pubkey(&vpn->device, key32);
			if(!peer) {
				LOG_WARN("peer not found for confirmation [%s]", key_b64);
				continue;
			}

			peer->last_ipc_rx = chipvpn_get_tick();

			continue;
		}

		if(section == COMMAND_DEVICE_SECTION) {
			if(strcmp(key, "cpu") == 0) {
				int cpu;
				if(sscanf(value, "%i", &cpu) != 1 || cpu < 0 || cpu >= CPU_SETSIZE) {
					LOG_FATAL("failed to parse cpu [%s]", value);
					return;
				}

				cpu_set_t set;
				CPU_ZERO(&set);
				CPU_SET(cpu, &set);

				if(sched_setaffinity(0, sizeof(set), &set) != 0) {
					LOG_FATAL("failed to set cpu affinity [%i]", cpu);
					return;
				}
				continue;
			}

			if(strcmp(key, "name") == 0) {
				char name[IF_NAMESIZE + 1];
				if(sscanf(value, "%16[^\n]", name) != 1) {
					LOG_FATAL("failed to parse interface name [%s]", value);
					return;
				}

				if(!chipvpn_device_set_name(&vpn->device, name)) {
					LOG_FATAL("failed to set interface name [%s]", name);
					return;
				}

				LOG_INFO("interface name [%s]", name);
				continue;
			}

			if(strcmp(key, "network") == 0) {
				char address[128];
				int prefix;
				if(sscanf(value, "[%45[^]]]/%i", address, &prefix) != 2 && sscanf(value, "%45[^/]/%i", address, &prefix) != 2) {
					LOG_FATAL("failed to parse network [%s]", value);
					return;
				}

				chipvpn_address_t network;
				if(!chipvpn_address_set_ip(&network, address)) {
					LOG_FATAL("invalid network address [%s]", address);
					return;
				}

				if(
					(network.type == CHIPVPN_ADDRESS_IPV6 && (prefix < 0 || prefix > 128)) ||
					(network.type == CHIPVPN_ADDRESS_IPV4 && (prefix < 0 || prefix > 32))
				) {
					LOG_FATAL("invalid network prefix [%i] for [%s]", prefix, address);
					return;
				}

				network.prefix = (uint8_t)prefix;
				if(!chipvpn_device_set_address(&vpn->device, &network)) {
					LOG_FATAL("failed to set interface address [%s]/%i", address, prefix);
					return;
				}

				LOG_INFO("interface address: [%s]/%u", chipvpn_address_to_char(&network), network.prefix);
				continue;
			}

			if(strcmp(key, "private") == 0) {
				char key_b64[1024];
				if(sscanf(value, "%1023s", key_b64) != 1) {
					LOG_FATAL("failed to parse private key");
					return;
				}

				chipvpn_device_set_private_key(&vpn->device, key_b64);
				continue;
			}

			if(strcmp(key, "mtu") == 0) {
				int mtu;
				if(sscanf(value, "%i", &mtu) != 1 || mtu <= 0) {
					LOG_FATAL("failed to parse mtu [%s]", value);
					return;
				}

				if(!chipvpn_device_set_mtu(&vpn->device, mtu)) {
					LOG_FATAL("failed to set interface mtu [%i]", mtu);
					return;
				}

				LOG_INFO("interface mtu [%u]", (unsigned int)mtu);
				continue;
			}

			if(strcmp(key, "txqueuelen") == 0) {
				int qlen;
				if(sscanf(value, "%i", &qlen) != 1 || qlen < 0) {
					LOG_FATAL("failed to parse txqueuelen [%s]", value);
					return;
				}

				if(!chipvpn_device_set_txqueuelen(&vpn->device, qlen)) {
					LOG_FATAL("failed to set interface txqueuelen [%i]", qlen);
					return;
				}

				LOG_INFO("interface txqueuelen [%u]", (unsigned int)qlen);
				continue;
			}

			if(strcmp(key, "bind") == 0) {
				char address[128];
				int port;
				if(sscanf(value, "[%45[^]]]:%i", address, &port) != 2 && sscanf(value, "%45[^:]:%i", address, &port) != 2) {
					LOG_FATAL("failed to parse bind [%s]", value);
					return;
				}

				if(port < 0 || port > 65535) {
					LOG_FATAL("invalid bind port [%i]", port);
					return;
				}

				chipvpn_address_t bind;
				if(!chipvpn_address_set_ip(&bind, address)) {
					LOG_FATAL("invalid bind address [%s]", address);
					return;
				}

				bind.port = (uint16_t)port;
				if(!chipvpn_udp_bind(&vpn->udp, &bind)) {
					LOG_FATAL("failed to bind to [%s]:%u", address, bind.port);
					return;
				}

				LOG_INFO("binding to [%s]:%u", chipvpn_address_to_char(&bind), bind.port);
				continue;
			}

			if(strcmp(key, "sendbuf") == 0) {
				int sendbuf;
				if(sscanf(value, "%i", &sendbuf) != 1 || sendbuf <= 0) {
					LOG_FATAL("failed to parse sendbuf [%s]", value);
					return;
				}

				chipvpn_udp_set_sendbuf(&vpn->udp, sendbuf);
				LOG_INFO("interface sendbuf [%u] byte(s)", (unsigned int)sendbuf);
				continue;
			}

			if(strcmp(key, "recvbuf") == 0) {
				int recvbuf;
				if(sscanf(value, "%i", &recvbuf) != 1 || recvbuf <= 0) {
					LOG_FATAL("failed to parse recvbuf [%s]", value);
					return;
				}

				chipvpn_udp_set_recvbuf(&vpn->udp, recvbuf);
				LOG_INFO("interface recvbuf [%u] byte(s)", (unsigned int)recvbuf);
				continue;
			}

			if(strcmp(key, "fwmark") == 0) {
				int fwmark;
				if(sscanf(value, "%i", &fwmark) != 1) {
					LOG_FATAL("failed to parse fwmark [%s]", value);
					return;
				}

				chipvpn_udp_set_fwmark(&vpn->udp, fwmark);
				LOG_INFO("interface fwmark [%i]", fwmark);
				continue;
			}

			if(strcmp(key, "postup") == 0) {
				chipvpn_device_set_postup(&vpn->device, value);
				continue;
			}

			if(strcmp(key, "postdown") == 0) {
				chipvpn_device_set_postdown(&vpn->device, value);
				continue;
			}

			if(strcmp(key, "ifup") == 0) {
				chipvpn_device_set_enabled(&vpn->device);
				continue;
			}

			if(strcmp(key, "ifdown") == 0) {
				chipvpn_device_set_disabled(&vpn->device);
				continue;
			}

			LOG_WARN("unknown device config key [%s], ignoring", key);
			continue;
		}

		if(section == COMMAND_PEER_SECTION) {
			if(!peer_open) {
				LOG_FATAL("no active peer for config key [%s]", key);
				return;
			}

			if(!chipvpn_config_peer_line(vpn, key, value)) {
				chipvpn_config_close_peer();
				return;
			}

			peer_pending = true;
			continue;
		}

		LOG_WARN("config key [%s] outside valid section, ignoring", key);
		continue;
	}

	chipvpn_config_apply_peer(vpn);
}
