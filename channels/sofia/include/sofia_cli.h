/*
 * GABPBX -- Germán Aracil Boned PBX.
 *
 * Copyright (C) 2008 - present, Germán Luis Aracil Boned <garacilb@gmail.com>
 *
 * Copyleft: GABPBX is free software, distributed under the terms of
 * the GNU General Public License Version 2.
 */

#ifndef CHAN_SOFIA_CLI_H
#define CHAN_SOFIA_CLI_H

struct ast_cli_entry;
struct ast_cli_args;

char *sofia_cli_show_peers(struct ast_cli_entry *e, int cmd, struct ast_cli_args *a);
char *sofia_cli_show_peer(struct ast_cli_entry *e, int cmd, struct ast_cli_args *a);
char *sofia_cli_show_inuse(struct ast_cli_entry *e, int cmd, struct ast_cli_args *a);
char *sofia_cli_show_settings(struct ast_cli_entry *e, int cmd, struct ast_cli_args *a);
char *sofia_cli_show_version(struct ast_cli_entry *e, int cmd, struct ast_cli_args *a);
char *sofia_set_debug(struct ast_cli_entry *e, int cmd, struct ast_cli_args *a);
char *sofia_cli_reload(struct ast_cli_entry *e, int cmd, struct ast_cli_args *a);
char *sofia_cli_prune_realtime(struct ast_cli_entry *e, int cmd, struct ast_cli_args *a);
char *sofia_cli_show_registry(struct ast_cli_entry *e, int cmd, struct ast_cli_args *a);
char *sofia_cli_unregister(struct ast_cli_entry *e, int cmd, struct ast_cli_args *a);
char *sofia_cli_qualify_peer(struct ast_cli_entry *e, int cmd, struct ast_cli_args *a);
/* The chan_sip commands chan_sofia lacked until 1.9.37: sofia_cli.c, except sip show mwi (sofia_subscribe.c, where the
 * outbound MWI subscriptions are). sip show domains/sched/objects are in chan_sofia.c, next to what they read. */
char *sofia_cli_show_users(struct ast_cli_entry *e, int cmd, struct ast_cli_args *a);
char *sofia_cli_show_user(struct ast_cli_entry *e, int cmd, struct ast_cli_args *a);
char *sofia_cli_show_tcp(struct ast_cli_entry *e, int cmd, struct ast_cli_args *a);
char *sofia_cli_show_subscriptions(struct ast_cli_entry *e, int cmd, struct ast_cli_args *a);
char *sofia_cli_show_mwi(struct ast_cli_entry *e, int cmd, struct ast_cli_args *a);

#endif /* CHAN_SOFIA_CLI_H */
