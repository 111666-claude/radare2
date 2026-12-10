#include <r_core.h>
#include "minunit.h"

typedef struct {
	RCons *cons;
	bool expired;
} AnalysisTimeout;

static void expire_analysis_timeout(void *user) {
	AnalysisTimeout *state = user;
	if (state->cons->timeout && !state->expired) {
		// Advance the deadline without depending on the analysis speed.
		state->cons->timeout = r_time_now_mono () - 1;
		state->expired = true;
	}
}

bool test_call_analysis_timeout(void) {
	const char *commands[] = { "aac", "aac*", "aaci", "aaci*" };
	size_t i;
	for (i = 0; i < R_ARRAY_SIZE (commands); i++) {
		RCore *core = r_core_new ();
		r_config_set (core->config, "asm.arch", "x86");
		r_config_set_i (core->config, "asm.bits", 64);
		RIODesc *file = r_core_file_open (core, "malloc://64", R_PERM_RWX, 0);
		mu_assert_notnull (file, "open instruction memory");
		mu_assert_notnull (r_io_map_add (core->io, file->fd, R_PERM_RWX, 0, 0, 64), "map instruction memory");
		ut8 nops[64];
		memset (nops, 0x90, sizeof (nops));
		mu_assert_true (r_io_write_at (core->io, 0, nops, sizeof (nops)), "write instructions without calls");
		r_config_set_i (core->config, "anal.timeout", 1);
		AnalysisTimeout state = { .cons = core->cons };
		core->cons->cb_break = expire_analysis_timeout;
		core->cons->user = &state;
		r_core_cmd0 (core, commands[i]);
		bool expired = state.expired;
		bool interrupted = core->cons->timeout_break;
		bool cleared_deadline = core->cons->timeout == 0;

		r_config_set_i (core->config, "anal.timeout", 0);
		state.expired = false;
		r_cons_break_clear (core->cons);
		r_core_cmd0 (core, commands[i]);
		bool disabled = !state.expired && !core->cons->timeout_break;
		core->cons->cb_break = NULL;
		core->cons->user = NULL;
		r_core_free (core);

		mu_assert_true (expired, "call analysis arms anal.timeout even without discovered functions");
		mu_assert_true (interrupted, "call analysis stops at its deadline");
		mu_assert_true (cleared_deadline, "call analysis does not leak its deadline");
		mu_assert_true (disabled, "call analysis can run again with timeout disabled");
	}
	mu_end;
}

static RCore *inventory_test_core_new(void) {
	RCore *core = r_core_new ();
	r_config_set (core->config, "asm.arch", "x86");
	r_config_set_i (core->config, "asm.bits", 64);
	RIODesc *file = r_core_file_open (core, "malloc://0x1000", R_PERM_RWX, 0);
	if (!file || !r_io_map_add (core->io, file->fd, R_PERM_RWX, 0, 0, 0x1000)) {
		r_core_free (core);
		return NULL;
	}
	// push;mov rbp,rsp;nop;ret at 0x100, ret at 0x200, ret at 0x300
	const ut8 code[] = {
		0x55, 0x48, 0x89, 0xe5, 0x90, 0xc3,
	};
	if (!r_io_write_at (core->io, 0x100, code, sizeof (code))
		|| !r_io_write_at (core->io, 0x200, "\xc3", 1)
		|| !r_io_write_at (core->io, 0x300, "\xc3", 1)) {
		r_core_free (core);
		return NULL;
	}
	r_core_cmd0 (core, "af @ 0x100");
	// an analysis function already owns 0x100, so af+ is required to add a
	// second entry whose range overlaps the first one
	r_core_cmd0 (core, "af+ 0x101 inner");
	r_core_cmd0 (core, "af @ 0x200");
	r_core_cmd0 (core, "af @ 0x300");
	r_core_cmd0 (core, "f alias_one = 0x100");
	return core;
}

static const RCoreFcnInventoryEntry *inventory_find(const RCoreFcnInventory *inv, ut64 addr) {
	RListIter *iter;
	RCoreFcnInventoryEntry *entry;
	r_list_foreach (inv->entries, iter, entry) {
		if (entry->addr == addr) {
			return entry;
		}
	}
	return NULL;
}

bool test_fcn_inventory_lists_every_function_sorted(void) {
	RCore *core = inventory_test_core_new ();
	mu_assert_notnull (core, "create inventory core");
	RCoreFcnInventory *inv = r_core_anal_fcn_inventory_new (core, 0, 0);
	mu_assert_notnull (inv, "build inventory");
	mu_assert_eq (inv->total, 4, "all four functions considered");
	mu_assert_eq (r_list_length (inv->entries), 4, "all four functions listed");
	mu_assert_false (inv->canceled, "unbounded run completes");
	// entries must be sorted by address
	ut64 prev = 0;
	RListIter *iter;
	RCoreFcnInventoryEntry *entry;
	r_list_foreach (inv->entries, iter, entry) {
		mu_assert_true (entry->addr >= prev, "entries sorted by address");
		prev = entry->addr;
	}
	// analysis-only functions are never reported as confirmed
	r_list_foreach (inv->entries, iter, entry) {
		mu_assert_eq (entry->origin, R_CORE_FCN_ORIGIN_ANALYSIS, "no bin metadata in malloc image");
		mu_assert_false (entry->confirmed, "inferred functions stay unconfirmed");
	}
	r_core_anal_fcn_inventory_free (inv);
	r_core_free (core);
	mu_end;
}

bool test_fcn_inventory_marks_overlap_and_alias(void) {
	RCore *core = inventory_test_core_new ();
	mu_assert_notnull (core, "create inventory core");
	RCoreFcnInventory *inv = r_core_anal_fcn_inventory_new (core, 0, 0);
	const RCoreFcnInventoryEntry *at_100 = inventory_find (inv, 0x100);
	const RCoreFcnInventoryEntry *at_101 = inventory_find (inv, 0x101);
	const RCoreFcnInventoryEntry *at_200 = inventory_find (inv, 0x200);
	mu_assert_notnull (at_100, "entry at 0x100");
	mu_assert_notnull (at_101, "entry at 0x101");
	mu_assert_notnull (at_200, "entry at 0x200");
	mu_assert_true (at_100->overlap, "0x100 overlaps 0x101");
	mu_assert_true (at_101->overlap, "0x101 overlaps 0x100");
	mu_assert_false (at_200->overlap, "0x200 stands alone");
	mu_assert_true (at_100->alias, "second flag at 0x100 is an alias");
	mu_assert_false (at_200->alias, "0x200 has a single name");
	r_core_anal_fcn_inventory_free (inv);
	r_core_free (core);
	mu_end;
}

bool test_fcn_inventory_limit_reports_partial_prefix(void) {
	RCore *core = inventory_test_core_new ();
	mu_assert_notnull (core, "create inventory core");
	RCoreFcnInventory *inv = r_core_anal_fcn_inventory_new (core, 2, 0);
	mu_assert_notnull (inv, "build bounded inventory");
	mu_assert_true (inv->canceled, "limit stops the inventory");
	mu_assert_eq (r_list_length (inv->entries), 2, "only the budgeted prefix is listed");
	mu_assert_eq (inv->total, 4, "total still reports the whole function set");
	// the listed prefix is the two lowest addresses
	const RCoreFcnInventoryEntry *first = r_list_first (inv->entries);
	const RCoreFcnInventoryEntry *second = r_list_get_n (inv->entries, 1);
	mu_assert_eq (first->addr, 0x100, "prefix starts at the lowest address");
	mu_assert_eq (second->addr, 0x101, "prefix keeps address order");
	r_core_anal_fcn_inventory_free (inv);
	r_core_free (core);
	mu_end;
}

static bool inventory_test_is_breaked(RCons *cons) {
	return cons->context->breaked;
}

// r_cons_break_push() clears the breaked flag when opening a fresh scope, so a
// one-shot context break would be invisible to the inventory loop. Re-arm it
// from every break poll instead, mirroring a user holding Ctrl-C.
static void inventory_force_break(void *user) {
	RCore *core = user;
	core->cons->context->breaked = true;
}

bool test_fcn_inventory_cancel_marks_completed_prefix(void) {
	RCore *core = inventory_test_core_new ();
	mu_assert_notnull (core, "create inventory core");
	// The inventory opens a fresh break scope, which clears any pre-armed
	// break flag. Re-arm it from every break poll instead; r_cons_is_breaked()
	// invokes cb_break before reading the flag. Console break polling is also
	// disabled with --with-checks-level=0, so keep the rtti-style callback.
	core->print->consb.is_breaked = inventory_test_is_breaked;
	core->cons->cb_break = inventory_force_break;
	core->cons->user = core;
	RCoreFcnInventory *inv = r_core_anal_fcn_inventory_new (core, 0, 0);
	mu_assert_notnull (inv, "interrupted build still returns an inventory");
	mu_assert_true (inv->canceled, "cancellation is visible in the report");
	mu_assert_eq (r_list_length (inv->entries), 0, "no entry follows an immediate break");
	mu_assert_eq (inv->total, 4, "total still names the work that was pending");
	core->cons->cb_break = NULL;
	core->cons->user = NULL;
	r_cons_break_clear (core->cons);
	r_core_anal_fcn_inventory_free (inv);
	r_core_free (core);
	mu_end;
}

bool test_fcn_inventory_is_deterministic(void) {
	RCore *core = inventory_test_core_new ();
	mu_assert_notnull (core, "create inventory core");
	r_cons_reset (core->cons);
	RCoreFcnInventory *first = r_core_anal_fcn_inventory_new (core, 0, 0);
	mu_assert_true (r_core_anal_fcn_inventory_print (core, first, true) == 0, "json print");
	const char *first_text = r_cons_get_buffer (core->cons, NULL);
	mu_assert_notnull (first_text, "first json output");
	r_core_anal_fcn_inventory_free (first);
	r_cons_reset (core->cons);
	RCoreFcnInventory *second = r_core_anal_fcn_inventory_new (core, 0, 0);
	mu_assert_true (r_core_anal_fcn_inventory_print (core, second, true) == 0, "json print again");
	const char *second_text = r_cons_get_buffer (core->cons, NULL);
	mu_assert_streq (first_text, second_text, "repeated inventory output is byte-identical");
	r_core_anal_fcn_inventory_free (second);
	r_core_free (core);
	mu_end;
}

bool test_fcn_inventory_empty_image(void) {
	RCore *core = r_core_new ();
	mu_assert_notnull (core, "create bare core");
	RCoreFcnInventory *inv = r_core_anal_fcn_inventory_new (core, 0, 0);
	mu_assert_notnull (inv, "empty inventory builds");
	mu_assert_eq (r_list_length (inv->entries), 0, "no entries without functions");
	mu_assert_false (inv->canceled, "empty image is a complete result");
	r_core_anal_fcn_inventory_free (inv);
	r_core_free (core);
	mu_end;
}

int all_tests(void) {
	mu_run_test (test_call_analysis_timeout);
	mu_run_test (test_fcn_inventory_lists_every_function_sorted);
	mu_run_test (test_fcn_inventory_marks_overlap_and_alias);
	mu_run_test (test_fcn_inventory_limit_reports_partial_prefix);
	mu_run_test (test_fcn_inventory_cancel_marks_completed_prefix);
	mu_run_test (test_fcn_inventory_is_deterministic);
	mu_run_test (test_fcn_inventory_empty_image);
	return tests_passed != tests_run;
}

int main(int argc, char **argv) {
	return all_tests ();
}
