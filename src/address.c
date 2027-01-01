#include <stdbool.h>
#include <stddef.h>
#include <string.h>
#include "address.h"
#include <sys/socket.h>
#include <netinet/in.h>
#include <arpa/inet.h>
#include <stdio.h>

bool chipvpn_address_set_ip(chipvpn_address_t *address, const char *ip) {
	if(inet_pton(AF_INET, ip, &address->ipv4) == 1) {
		address->type = CHIPVPN_ADDRESS_IPV4;
		return true;
	}
	
	if(inet_pton(AF_INET6, ip, address->ipv6) == 1) {
		address->type = CHIPVPN_ADDRESS_IPV6;
		return true;
	}
	
	return false;
}

bool chipvpn_address_endpoint_match(chipvpn_address_t *left, chipvpn_address_t *right) {
	if(left->type != right->type || left->port != right->port) {
		return false;
	}

	if(left->type == CHIPVPN_ADDRESS_IPV4) {
		return left->ipv4 == right->ipv4;
	}

	if(left->type == CHIPVPN_ADDRESS_IPV6) {
		return memcmp(left->ipv6, right->ipv6, sizeof(left->ipv6)) == 0;
	}

	return false;
}

const char *chipvpn_address_to_char(chipvpn_address_t *address) {
	static char result[INET6_ADDRSTRLEN];

	if(address->type == CHIPVPN_ADDRESS_IPV4) {
		if(inet_ntop(AF_INET, &address->ipv4, result, sizeof(result)) != NULL) {
			return result;
		}
	}

	if(address->type == CHIPVPN_ADDRESS_IPV6) {
		if(inet_ntop(AF_INET6, address->ipv6, result, sizeof(result)) != NULL) {
			return result;
		}
	}

	result[0] = '\0';
	return result;
}
