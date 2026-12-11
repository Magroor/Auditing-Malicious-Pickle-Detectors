"""SP-CB of the original runs, for the checks on the pinned libraries and the within-fold cross-source AUC.

fit_sp_cb below is copied unchanged from app/experiments_v2/colab_v2_eval.py, lines 433 to 437 (SHA-256 of the
file with LF line endings 58f69f4721f74013...). The same text is at lines 444 to 448 of the release copy
release/github_upload/app/experiments_v2/colab_v2_eval.py (10c3eb643a8b23f5..., also with LF line
endings). The development run calls it
in fuse_eval.dev_cv as fit_sp_cb(Fr[tr], y[tr], rep), with Fr = freq(float32 opcode counts), and the external
scoring calls it in pickleball_eval.train_dev_models as fit_sp_cb(freq(R[train]), y[train], 0) on all 886
unique files, then scores freq(B["R"]) of each checkpoint. CatBoost writes its training files to a folder
catboost_info in the working folder, so the fit runs inside a new temporary folder, never inside the folder of
these scripts, and the previous working folder is restored afterwards. Static features only: nothing is
unpickled or loaded as a model.
"""
import contextlib
import os
import tempfile

HERE = os.path.dirname(os.path.abspath(__file__))


def fit_sp_cb(Ftr, ytr, seed):
    from catboost import CatBoostClassifier
    keep = Ftr.sum(0) > 0
    cb = CatBoostClassifier(verbose=0, random_seed=seed, thread_count=-1).fit(Ftr[:, keep], ytr)
    return lambda Fte: cb.predict_proba(Fte[:, keep])[:, 1]


def inside(p, root):
    """True when p is root or lies below it (a string test, so drives C: and D: compare without error)."""
    p, root = os.path.normcase(os.path.abspath(p)), os.path.normcase(os.path.abspath(root))
    return p == root or p.startswith(root.rstrip(os.sep) + os.sep)


@contextlib.contextmanager
def in_temp_dir():
    old = os.getcwd()
    with tempfile.TemporaryDirectory(prefix="wfauc_spcb_", ignore_cleanup_errors=True) as d:
        if inside(d, HERE):
            raise RuntimeError("the temporary folder lies inside the folder of the scripts")
        os.chdir(d)
        try:
            yield d
        finally:
            os.chdir(old)


def fit_sp_cb_in_temp_dir(Ftr, ytr, seed):
    with in_temp_dir():
        return fit_sp_cb(Ftr, ytr, seed)


def fold_model(Fr, y, tr, seed, freq):
    """SP-CB of one training set, as wfauc_common.fit_fold_models returns the other detectors:
    (development scorer of row indices, checkpoint scorer of a batch dict with the opcode counts "R")."""
    f = fit_sp_cb_in_temp_dir(Fr[tr], y[tr], seed)
    return (lambda idx, _f=f: _f(Fr[idx]), lambda B, _f=f: _f(freq(B["R"])))
