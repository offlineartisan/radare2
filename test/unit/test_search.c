#include <r_search.h>
#include "minunit.h"

typedef struct {
	int reads;
	int begins;
	int ends;
	bool cancel_after_read;
	bool fail_read;
	bool fail_begin;
} SearchBreakState;

static bool begin_search(void *user) {
	SearchBreakState *state = user;
	state->begins++;
	return !state->fail_begin;
}

static bool check_search(void *user) {
	SearchBreakState *state = user;
	return state->cancel_after_read && state->reads > 0;
}

static void end_search(void *user) {
	SearchBreakState *state = user;
	state->ends++;
}

static int read_search_data(RIO *io, ut64 addr, ut8 *buf, int len) {
	SearchBreakState *state = io->coreb.core;
	state->reads++;
	if (state->fail_read) {
		return -1;
	}
	memset (buf, 'a', len);
	return len;
}

static bool test_search_maps_with_break(void) {
	SearchBreakState state = { .cancel_after_read = true };
	const RBreakBind brk = { .user = &state, .begin = begin_search, .check = check_search, .end = end_search };
	RIO io = { .coreb.core = &state };
	RSearch *search = r_search_new (R_SEARCH_REGEXP);
	mu_assert_notnull (search, "create search");
	search->iob.io = &io;
	search->iob.read_at = read_search_data;
	mu_assert_true (r_search_kw_add (search, r_search_keyword_new_regexp ("/z/", NULL)), "add regexp");
	RIOMap first = { .itv = { .addr = 0, .size = 0x2000 } };
	RIOMap second = { .itv = { .addr = 0x4000, .size = 0x1000 } };
	RList *maps = r_list_new ();
	mu_assert_notnull (maps, "create map list");
	r_list_append (maps, &second);
	r_list_append (maps, &first);

	mu_assert_eq (r_search_maps_with_break (search, maps, &brk), 0, "cancel a standalone search");
	mu_assert_eq (state.reads, 1, "cancel before the next read");
	mu_assert_eq (state.begins, 1, "one scope for the full search");
	mu_assert_eq (state.ends, 1, "close the cancelled scope");

	state = (SearchBreakState) { .fail_read = true };
	mu_assert_eq (r_search_maps_with_break (search, maps, &brk), -1, "propagate a read error");
	mu_assert_eq (state.ends, 1, "close the scope on error");

	state = (SearchBreakState) { .fail_begin = true };
	mu_assert_eq (r_search_maps_with_break (search, maps, &brk), -1, "propagate a scope setup error");
	mu_assert_eq (state.ends, 0, "a failed begin opens no scope");
	mu_assert_eq (state.reads, 0, "no reads after scope setup fails");

	state = (SearchBreakState) {0};
	mu_assert_eq (r_search_maps_with_break (search, maps, NULL), 0, "search without a binding");
	mu_assert ("read beyond the first chunk", state.reads > 1);
	r_list_free (maps);
	r_search_free (search);
	mu_end;
}

typedef struct {
	ut64 addr;
	int count;
} RegexpHits;

static int regexp_hit_cb(RSearchKeyword *kw, void *user, ut64 addr) {
	RegexpHits *hits = user;
	if (!hits->count) {
		hits->addr = addr;
	}
	hits->count++;
	return 1;
}

static RSearch *regexp_search(const char *regexp, RegexpHits *hits) {
	RSearch *rs = r_search_new (R_SEARCH_REGEXP);
	r_search_kw_add (rs, r_search_keyword_new_regexp (regexp, NULL));
	r_search_set_callback (rs, regexp_hit_cb, hits);
	r_search_begin (rs);
	return rs;
}

static bool test_regexp_update_across_blocks(void) {
	const ut8 data[] = "\x00\x01password=hunter2\x00\x02";
	const int len = sizeof (data) - 1;
	int cut;
	for (cut = 1; cut < len; cut++) {
		RegexpHits hits = {0};
		RSearch *rs = regexp_search ("/password=[a-z0-9]+/", &hits);
		r_search_update (rs, 0x100, data, cut);
		r_search_update (rs, 0x100 + cut, data + cut, len - cut);
		r_search_free (rs);
		mu_assert_eq (hits.count, 1, "one hit wherever the data is cut");
		mu_assert_eq (hits.addr, 0x102, "hit address");
	}
	mu_end;
}

static bool test_regexp_update_byte_by_byte(void) {
	const ut8 data[] = "ab abc abcd";
	const int len = sizeof (data) - 1;
	RegexpHits hits = {0};
	RSearch *rs = regexp_search ("/abc+d?/", &hits);
	int i;
	for (i = 0; i < len; i++) {
		r_search_update (rs, i, data + i, 1);
	}
	r_search_free (rs);
	mu_assert_eq (hits.count, 2, "growing hits are reported once");
	mu_assert_eq (hits.addr, 3, "first hit address");
	mu_end;
}

static bool test_regexp_update_gap(void) {
	RegexpHits hits = {0};
	RSearch *rs = regexp_search ("/password/", &hits);
	r_search_update (rs, 0x100, (const ut8 *)"pass", 4);
	r_search_update (rs, 0x200, (const ut8 *)"word", 4);
	mu_assert_eq (hits.count, 0, "blocks that are not contiguous are not joined");
	r_search_update (rs, 0x204, (const ut8 *)"pass", 4);
	r_search_begin (rs);
	r_search_update (rs, 0x208, (const ut8 *)"word", 4);
	mu_assert_eq (hits.count, 0, "r_search_begin starts a new stream");
	r_search_free (rs);
	mu_end;
}

typedef struct {
	const ut8 *data;
	ut64 base;
	size_t len;
	int reads;
	bool cancel_after_read;
} RkMemState;

static int rk_mem_read_at(RIO *io, ut64 addr, ut8 *buf, int len) {
	RkMemState *st = io->coreb.core;
	st->reads++;
	if (addr < st->base || len < 0 || (size_t)(addr - st->base) + (size_t)len > st->len) {
		return -1;
	}
	memcpy (buf, st->data + (addr - st->base), (size_t)len);
	return len;
}

static bool rk_is_breaked(RCons *cons) {
	(void)cons;
	return false;
}

static bool rk_break_check(void *user) {
	RkMemState *st = user;
	return st->cancel_after_read && st->reads > 0;
}

static int rk_err_cb(RSearchKeyword *kw, void *user, ut64 addr) {
	(void)kw;
	(void)user;
	(void)addr;
	return 0;
}

static RSearch *rk_make_search(RIO *io, const ut8 *needle, int nlen) {
	RSearch *s = r_search_new (R_SEARCH_RABIN_KARP);
	if (!s) {
		return NULL;
	}
	s->iob.io = io;
	s->iob.read_at = rk_mem_read_at;
	s->consb.is_breaked = rk_is_breaked;
	s->contiguous = 1;
	RSearchKeyword *kw = r_search_keyword_new (needle, nlen, NULL, 0, NULL);
	r_search_kw_add (s, kw);
	r_search_begin (s);
	return s;
}

static bool test_search_rk_return_and_trailing(void) {
	const ut8 interior[] = "xxAAABAAAyy";
	RkMemState st = { .data = interior, .base = 0x1000, .len = sizeof (interior) - 1 };
	RIO io = { .coreb.core = &st };
	RSearch *s = rk_make_search (&io, (const ut8 *)"AAABAAA", 7);
	mu_assert_notnull (s, "create rk search");
	mu_assert_eq (r_search_update_read (s, st.base, st.base + st.len), 1, "full scan returns hit count");
	mu_assert_eq (s->nhits, 1, "interior nhits");
	RSearchHit *hit = r_list_first (s->hits);
	mu_assert_notnull (hit, "interior hit present");
	mu_assert_eq (hit->addr, 0x1002, "interior hit addr");
	r_search_free (s);

	const ut8 trailing[] = "ZZZZAAABAAA";
	st = (RkMemState) { .data = trailing, .base = 0x2000, .len = sizeof (trailing) - 1 };
	s = rk_make_search (&io, (const ut8 *)"AAABAAA", 7);
	mu_assert_eq (r_search_update_read (s, st.base, st.base + st.len), 1, "trailing match at to - klen");
	mu_assert_eq (s->nhits, 1, "trailing nhits");
	hit = r_list_first (s->hits);
	mu_assert_notnull (hit, "trailing hit present");
	mu_assert_eq (hit->addr, 0x2004, "trailing hit addr");
	r_search_free (s);

	const ut8 exact[] = "AAABAAA";
	st = (RkMemState) { .data = exact, .base = 0x3000, .len = sizeof (exact) - 1 };
	s = rk_make_search (&io, (const ut8 *)"AAABAAA", 7);
	mu_assert_eq (r_search_update_read (s, st.base, st.base + st.len), 1, "exact buffer length match");
	mu_assert_eq (s->nhits, 1, "exact nhits");
	hit = r_list_first (s->hits);
	mu_assert_notnull (hit, "exact hit present");
	mu_assert_eq (hit->addr, 0x3000, "exact hit addr");
	mu_assert_eq (r_search_update_read (s, 0x3005, 0x3002), 0, "reversed range returns 0");
	mu_assert_eq (r_search_update_read (s, 0x3000, 0x3006), 0, "range shorter than klen returns 0");
	r_search_free (s);

	s = rk_make_search (&io, (const ut8 *)"AAABAAA", 7);
	r_search_set_callback (s, rk_err_cb, NULL);
	mu_assert_eq (r_search_update_read (s, st.base, st.base + st.len), -1, "callback error on trailing window returns -1");
	r_search_free (s);

	st = (RkMemState) { .data = interior, .base = 0x1000, .len = sizeof (interior) - 1 };
	s = rk_make_search (&io, (const ut8 *)"AAABAAA", 7);
	r_search_set_callback (s, rk_err_cb, NULL);
	mu_assert_eq (r_search_update_read (s, st.base, st.base + st.len), -1, "callback error on interior window returns -1");
	r_search_free (s);

	mu_end;
}

static bool test_search_rk_chunk_boundaries(void) {
	ut8 buf[0x2000];
	memset (buf, 'Z', sizeof (buf));
	const char *pat = "AAABAAA";
	const ut32 klen = 7;
	memcpy (buf + 0, pat, klen);
	memcpy (buf + 0x1000 - klen, pat, klen);
	memcpy (buf + 0x1000 - 3, pat, klen);
	memcpy (buf + sizeof (buf) - klen, pat, klen);

	RkMemState st = { .data = buf, .base = 0, .len = sizeof (buf) };
	RIO io = { .coreb.core = &st };
	RSearch *s = rk_make_search (&io, (const ut8 *)pat, klen);
	s->overlap = true;
	mu_assert_eq (r_search_update_read (s, 0, sizeof (buf)), 4, "all 4 chunk-boundary hits with overlap");
	const ut64 expected_ov[4] = { 0, 0x1000 - klen, 0x1000 - 3, sizeof (buf) - klen };
	RListIter *iter;
	RSearchHit *hit;
	int idx = 0;
	r_list_foreach (s->hits, iter, hit) {
		mu_assert_eq (hit->addr, expected_ov[idx], "overlap boundary hit addr");
		idx++;
	}
	mu_assert_eq (idx, 4, "4 overlap boundary hits recorded");
	r_search_free (s);

	s = rk_make_search (&io, (const ut8 *)pat, klen);
	s->overlap = false;
	mu_assert_eq (r_search_update_read (s, 0, sizeof (buf)), 3, "non-overlap skips overlapping straddle hit");
	const ut64 expected_noov[3] = { 0, 0x1000 - klen, sizeof (buf) - klen };
	idx = 0;
	r_list_foreach (s->hits, iter, hit) {
		mu_assert_eq (hit->addr, expected_noov[idx], "non-overlap boundary hit addr");
		idx++;
	}
	mu_assert_eq (idx, 3, "3 non-overlap boundary hits recorded");
	r_search_free (s);

	const ut8 ov_end[] = "AAAAA";
	st = (RkMemState) { .data = ov_end, .base = 0, .len = sizeof (ov_end) - 1 };
	s = rk_make_search (&io, (const ut8 *)"AAAA", 4);
	s->overlap = false;
	mu_assert_eq (r_search_update_read (s, 0, st.len), 1, "skip suppresses overlapping final window");
	r_search_free (s);

	s = rk_make_search (&io, (const ut8 *)"AAAA", 4);
	s->overlap = true;
	mu_assert_eq (r_search_update_read (s, 0, st.len), 2, "overlap reports final window");
	r_search_free (s);

	st = (RkMemState) { .data = buf, .base = 0, .len = sizeof (buf), .cancel_after_read = true };
	const RBreakBind brk = { .user = &st, .check = rk_break_check };
	s = rk_make_search (&io, (const ut8 *)pat, klen);
	RIOMap m = { .itv = { .addr = 0, .size = sizeof (buf) } };
	RList *maps = r_list_new ();
	r_list_append (maps, &m);
	mu_assert_eq (r_search_maps_with_break (s, maps, &brk), 1, "break stops after first chunk preserving hits");
	mu_assert_eq (st.reads, 1, "only one chunk read before break");
	r_list_free (maps);
	r_search_free (s);

	mu_end;
}

static bool test_search_rk_zero_shift_lengths(void) {
	const ut8 single[] = "ababa";
	RkMemState st = { .data = single, .base = 0x100, .len = sizeof (single) - 1 };
	RIO io = { .coreb.core = &st };
	RSearch *s = rk_make_search (&io, (const ut8 *)"a", 1);
	mu_assert_eq (r_search_update_read (s, st.base, st.base + st.len), 3, "klen=1 matches including trailing byte");
	const ut64 expected1[3] = { 0x100, 0x102, 0x104 };
	RListIter *iter;
	RSearchHit *hit;
	int idx = 0;
	r_list_foreach (s->hits, iter, hit) {
		mu_assert_eq (hit->addr, expected1[idx], "klen=1 hit addr");
		idx++;
	}
	r_search_free (s);

	const ut32 lens[3] = { 64, 65, 128 };
	int li;
	for (li = 0; li < 3; li++) {
		ut32 klen = lens[li];
		ut8 pat[128];
		ut8 hay[256];
		ut32 i;
		for (i = 0; i < klen; i++) {
			pat[i] = (ut8)('A' + (i % 26));
		}
		memset (hay, 'z', sizeof (hay));
		memcpy (hay + 0, pat, klen);
		memcpy (hay + sizeof (hay) - klen, pat, klen);

		st = (RkMemState) { .data = hay, .base = 0x5000, .len = sizeof (hay) };
		s = rk_make_search (&io, pat, (int)klen);
		mu_assert_eq (r_search_update_read (s, st.base, st.base + st.len), 2, "zero-shift klen hits start and end");
		hit = r_list_first (s->hits);
		mu_assert_notnull (hit, "first hit present");
		mu_assert_eq (hit->addr, 0x5000, "zero-shift first hit addr");
		hit = r_list_last (s->hits);
		mu_assert_eq (hit->addr, 0x5000 + sizeof (hay) - klen, "zero-shift trailing hit addr");
		r_search_free (s);
	}
	mu_end;
}

static bool test_search_rk_align_and_maxhits(void) {
	const ut8 aligned[] = "XXABABABYY";
	RkMemState st = { .data = aligned, .base = 0, .len = sizeof (aligned) - 1 };
	RIO io = { .coreb.core = &st };
	RSearch *s = rk_make_search (&io, (const ut8 *)"ABAB", 4);
	s->align = 4;
	s->overlap = false;
	mu_assert_eq (r_search_update_read (s, 0, st.len), 1, "unaligned hit neither counts nor skips aligned hit");
	mu_assert_eq (s->nhits, 1, "aligned nhits");
	RSearchHit *hit = r_list_first (s->hits);
	mu_assert_notnull (hit, "aligned hit present");
	mu_assert_eq (hit->addr, 4, "aligned hit at offset 4");
	r_search_free (s);

	const ut8 seq[] = "ABABABABAB";
	st = (RkMemState) { .data = seq, .base = 0, .len = sizeof (seq) - 1 };
	s = rk_make_search (&io, (const ut8 *)"ABAB", 4);
	s->contiguous = 0;
	s->overlap = false;
	mu_assert_eq (r_search_update_read (s, 0, st.len), 1, "ignored sequential hit not counted and keeps non-overlap skip");
	mu_assert_eq (s->nhits, 1, "non-contiguous nhits");
	r_search_free (s);

	const ut8 seq2[] = "ABABABAB";
	st = (RkMemState) { .data = seq2, .base = 0, .len = sizeof (seq2) - 1 };
	s = rk_make_search (&io, (const ut8 *)"ABAB", 4);
	s->contiguous = 1;
	s->overlap = false;
	mu_assert_eq (r_search_update_read (s, 0, st.len), 2, "contiguous finds both hits including trailing");
	r_search_free (s);

	s = rk_make_search (&io, (const ut8 *)"ABAB", 4);
	s->contiguous = 1;
	s->maxhits = 1;
	mu_assert_eq (r_search_update_read (s, 0, st.len), 1, "maxhits=1 stops after first hit");
	mu_assert_eq (r_search_update_read (s, 0, st.len), 0, "subsequent call respects reached maxhits");
	mu_assert_eq (s->nhits, 1, "nhits capped at maxhits");
	r_search_free (s);

	mu_end;
}

int main(void) {
	mu_run_test (test_search_maps_with_break);
	mu_run_test (test_regexp_update_across_blocks);
	mu_run_test (test_regexp_update_byte_by_byte);
	mu_run_test (test_regexp_update_gap);
	mu_run_test (test_search_rk_return_and_trailing);
	mu_run_test (test_search_rk_chunk_boundaries);
	mu_run_test (test_search_rk_zero_shift_lengths);
	mu_run_test (test_search_rk_align_and_maxhits);
	return tests_passed != tests_run;
}
