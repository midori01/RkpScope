#!/usr/bin/env bash
# Prepare src/lkm sources from gki_ksu_workflow's .github/patches/rkpvb.patch
# and adapt them for out-of-tree GKI 5.10-6.18 LKM builds.
set -euo pipefail

PATCH_PATH="${1:?usage: prepare_rkpvb_lkm.sh <rkpvb.patch> <out_dir>}"
OUT_DIR="${2:?usage: prepare_rkpvb_lkm.sh <rkpvb.patch> <out_dir>}"

python3 - "$PATCH_PATH" "$OUT_DIR" <<'PY'
import pathlib, sys

patch_path = pathlib.Path(sys.argv[1])
out_dir = pathlib.Path(sys.argv[2])
out_dir.mkdir(parents=True, exist_ok=True)

files = {}
cur = None
for line in patch_path.read_text().splitlines():
    if line.startswith("+++ b/"):
        cur = line[6:]
        files[cur] = []
    elif line.startswith("diff --git "):
        cur = None
    elif cur is not None:
        if line.startswith("@@"):
            continue
        if line.startswith("+"):
            files[cur].append(line[1:])

src = "\n".join(files["drivers/misc/rkpvb/rkpvb.c"]) + "\n"
hdr = "\n".join(files["drivers/misc/rkpvb/rkpvb_cbor.h"]) + "\n"

def replace_once(text, old, new, label):
    count = text.count(old)
    if count != 1:
        raise RuntimeError(f"Expected 1 occurrence for {label}, found {count}")
    return text.replace(old, new, 1)

# 1. Add <linux/version.h>
src = replace_once(
    src,
    "#include <linux/module.h>\n#include <linux/kernel.h>\n",
    "#include <linux/module.h>\n#include <linux/version.h>\n#include <linux/kernel.h>\n",
    "version.h include",
)

# 2. MODULE ksym wrappers (non-exported symbols on GKI) with __nocfi
ksyms_block = '''#include "rkpvb_cbor.h"

#define RKPVB_TAG "rkpvb: "

#ifdef MODULE
#ifndef __nocfi
#define __nocfi
#endif

typedef unsigned long (*rkpvb_kallsyms_lookup_t)(const char *name);
typedef int (*rkpvb_task_work_add_t)(struct task_struct *task,
\t\t\t\t     struct callback_head *twork,
\t\t\t\t     enum task_work_notify_mode notify);
typedef struct perf_event *(*rkpvb_reg_user_bp_t)(
\tstruct perf_event_attr *attr,
\tperf_overflow_handler_t triggered,
\tvoid *context,
\tstruct task_struct *tsk);
typedef void (*rkpvb_unreg_bp_t)(struct perf_event *bp);

static rkpvb_task_work_add_t rkpvb_sym_task_work_add;
static rkpvb_reg_user_bp_t   rkpvb_sym_reg_user_bp;
static rkpvb_unreg_bp_t      rkpvb_sym_unreg_bp;

static __nocfi unsigned long rkpvb_lookup_sym(rkpvb_kallsyms_lookup_t fn,
\t\t\t\t\t      const char *name)
{
\treturn fn(name);
}

static __nocfi int rkpvb_task_work_add(struct task_struct *task,
\t\t\t\t       struct callback_head *twork,
\t\t\t\t       enum task_work_notify_mode notify)
{
\treturn rkpvb_sym_task_work_add(task, twork, notify);
}

static __nocfi struct perf_event *rkpvb_reg_user_hw_bp(
\tstruct perf_event_attr *attr,
\tperf_overflow_handler_t triggered,
\tvoid *context,
\tstruct task_struct *tsk)
{
\treturn rkpvb_sym_reg_user_bp(attr, triggered, context, tsk);
}

static __nocfi void rkpvb_unreg_hw_bp(struct perf_event *bp)
{
\trkpvb_sym_unreg_bp(bp);
}

static int __init rkpvb_resolve_ksyms(void)
{
\tstruct kprobe kp = { .symbol_name = "kallsyms_lookup_name" };
\trkpvb_kallsyms_lookup_t lookup;
\tint ret;

\tret = register_kprobe(&kp);
\tif (ret < 0) {
\t\tpr_err(RKPVB_TAG "kprobe kallsyms_lookup_name failed: %d\\n", ret);
\t\treturn ret;
\t}
\tlookup = (rkpvb_kallsyms_lookup_t)kp.addr;
\tunregister_kprobe(&kp);
\tif (!lookup)
\t\treturn -ENOENT;

\trkpvb_sym_task_work_add = (rkpvb_task_work_add_t)
\t\trkpvb_lookup_sym(lookup, "task_work_add");
\trkpvb_sym_reg_user_bp = (rkpvb_reg_user_bp_t)
\t\trkpvb_lookup_sym(lookup, "register_user_hw_breakpoint");
\trkpvb_sym_unreg_bp = (rkpvb_unreg_bp_t)
\t\trkpvb_lookup_sym(lookup, "unregister_hw_breakpoint");

\tif (!rkpvb_sym_task_work_add || !rkpvb_sym_reg_user_bp || !rkpvb_sym_unreg_bp) {
\t\tpr_err(RKPVB_TAG "missing ksyms: task_work_add=%d reg_bp=%d unreg_bp=%d\\n",
\t\t       !!rkpvb_sym_task_work_add,
\t\t       !!rkpvb_sym_reg_user_bp,
\t\t       !!rkpvb_sym_unreg_bp);
\t\treturn -ENOENT;
\t}
\treturn 0;
}
#else
#define rkpvb_task_work_add(t, cb, m)         task_work_add((t), (cb), (m))
#define rkpvb_reg_user_hw_bp(a, h, c, t)      register_user_hw_breakpoint((a), (h), (c), (t))
#define rkpvb_unreg_hw_bp(ev)                 unregister_hw_breakpoint((ev))
static inline int rkpvb_resolve_ksyms(void) { return 0; }
#endif'''

src = replace_once(
    src,
    '#include "rkpvb_cbor.h"\n\n#define RKPVB_TAG "rkpvb: "',
    ksyms_block,
    "ksym wrapper block",
)

# 3. Rewrite non-exported calls to go through wrappers
src = replace_once(src, "if (task_work_add(current, &w->cb, TWA_RESUME))",
                   "if (rkpvb_task_work_add(current, &w->cb, TWA_RESUME))", "task_work_add(current)")
src = replace_once(src, "if (task_work_add(task, &w->cb, TWA_RESUME))",
                   "if (rkpvb_task_work_add(task, &w->cb, TWA_RESUME))", "task_work_add(task)")
src = replace_once(src, "ev = register_user_hw_breakpoint(&attr, rkpvb_bp_handler, NULL, current);",
                   "ev = rkpvb_reg_user_hw_bp(&attr, rkpvb_bp_handler, NULL, current);", "register_user_hw_breakpoint")
src = src.replace("\tunregister_hw_breakpoint(", "\trkpvb_unreg_hw_bp(")

# 4. Pre-6.1 mm->mmap fallback for VMA walk
src = replace_once(
    src,
    "\tVMA_ITERATOR(vmi, mm, 0);\n\tstruct vm_area_struct *vma;\n\tunsigned long base = 0;\n\n\tfor_each_vma(vmi, vma) {",
    "#if LINUX_VERSION_CODE >= KERNEL_VERSION(6, 1, 0)\n\tVMA_ITERATOR(vmi, mm, 0);\n\tstruct vm_area_struct *vma;\n\tunsigned long base = 0;\n\n\tfor_each_vma(vmi, vma) {\n#else\n\tstruct vm_area_struct *vma;\n\tunsigned long base = 0;\n\n\tfor (vma = mm->mmap; vma; vma = vma->vm_next) {\n#endif",
    "for_each_vma compat",
)

# 5. Avoid >2048B stack frame in rkpvb_set_targets (Wframe-larger-than on 6.1+)
old_set_targets_head = """static int rkpvb_set_targets(const char *text)
{
\tstruct rkpvb_target tmp[RKPVB_MAX_TARGETS];
\tint n = 0;
\tconst char *p = text;

\twhile (*p) {"""
new_set_targets_head = """static int rkpvb_set_targets(const char *text)
{
\tstruct rkpvb_target *tmp;
\tint n = 0;
\tconst char *p = text;

\ttmp = kzalloc(sizeof(*tmp) * RKPVB_MAX_TARGETS, GFP_KERNEL);
\tif (!tmp)
\t\treturn -ENOMEM;

\twhile (*p) {"""
if old_set_targets_head in src:
    idx = src.index(old_set_targets_head)
    end_marker = "\treturn 0;\n}\n"
    end_idx = src.index(end_marker, idx)
    body = src[idx + len(old_set_targets_head):end_idx]
    import re
    body = re.sub(r'^(\t+)(return -[^;]+;)', r'\1{ kfree(tmp); \2 }', body, flags=re.M)
    src = src[:idx] + new_set_targets_head + body + "\tkfree(tmp);\n" + src[end_idx:]

# 6. Resolve ksyms at init + use module_init under MODULE
src = replace_once(
    src,
    "\trkpvb_proc_dir = proc_mkdir(\"rkpvb\", NULL);",
    "\tret = rkpvb_resolve_ksyms();\n\tif (ret)\n\t\treturn ret;\n\n\trkpvb_proc_dir = proc_mkdir(\"rkpvb\", NULL);",
    "rkpvb_resolve_ksyms call",
)
src = replace_once(
    src,
    "device_initcall(rkpvb_init);",
    "#ifdef MODULE\nmodule_init(rkpvb_init);\n#else\ndevice_initcall(rkpvb_init);\n#endif",
    "module_init",
)
if "MODULE_AUTHOR(" not in src:
    src = src.replace(
        'MODULE_LICENSE("GPL");',
        'MODULE_LICENSE("GPL");\nMODULE_AUTHOR("midori01");\nMODULE_VERSION("1.0");',
        1,
    )

(out_dir / "rkpvb.c").write_text(src)
(out_dir / "rkpvb_cbor.h").write_text(hdr)
(out_dir / "Kbuild").write_text("obj-m := rkpvb.o\n")
print(f"Prepared {out_dir}/rkpvb.c ({len(src.splitlines())} lines) and rkpvb_cbor.h ({len(hdr.splitlines())} lines)")
PY