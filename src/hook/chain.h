#ifndef PC_CHAIN_H
#define PC_CHAIN_H

#include "common/config.h"
#include "proxy_proto.h"

int pc_is_localnet(const pc_config_t *cfg, uint32_t ip_net);

int pc_connect_chain(SOCKET s, pc_config_t *cfg, const struct sockaddr_in *target,
                     pfn_connect real_connect);

#endif /* PC_CHAIN_H */
