from __future__ import annotations

from qdaycheck import sshkeys

RSA2048 = "ssh-rsa AAAAB3NzaC1yc2EAAAADAQABAAABAQC9eY3en578ol0+hXQtLIl/CQJzPRBzBM8zTYCfeouC4jm/L66FdRSc7+U3PB17OTk063KB5dEvwmIPRC3Z2aIuXODYPBN8HiWK0pAJ5vxsxPjFEqidtKOtGoaKgp4kcpDWCGW+0e6PJopfSrpzq6qJjfSo4/0RPj3h6jr0vLwDYfo0NqKM/iL6tRJ95arFLDNmqhO8kU2zaMiPWRo/IyRNTdSmFA1yYCotP97yBDwtjThjxv8BmhSQ0OzA9UpKxSIgICx9plQpnl4CrOlUpxrHrGnhAmVC58xQ9e0kJIlwaZC4ETKBzH9qidLvFNDFOKmIncW2o7jhK9a5fdETNAP5 rsa2048"
RSA3072 = "ssh-rsa AAAAB3NzaC1yc2EAAAADAQABAAABgQDERUo2mH/SEjBUX0wQ4Q0lte/f9ArhIaAXVsTdw2tYu2/uDIm5eT8IbJIFVDciEZaf5cyOnhUbFfLGB5K4jr+ZjZK+fdpvbgR78ZalHITF2fv0vuAOwDYja50/HYy/8P/5anBq8vnQ4NRyHFUJTdtY+wQPYfxGyjXSIwAqvc5mgxdo1dYJ5CLH61rCeTUyM09x8xA0QD7QtQwbpxtIK4p45nBhK5/DIkfGFTxdpdHEd0zyK+k4w58JT8ZQ8Lewl82QIKmss5sppP2c8Eqh6XFusJ4IcRLRVO/YyZBgizJG7leBrFh975GvLTNmIOVVM+fEvObAoPaBIjLqAqBgnpxP4xYAebb+ASRf70FkpQO2ZHa2voJBhv7U+7zv0/pmiELcyAUg/56vUzDOBEXZY29r8pTqFmn7VeVeUqvnsK9h/Xw3eSbnC/+qGqg5bfLFrUwoSLhPadVSI9lZhxocciv+90ln4tubNndfsBHl9x4glz9mo2UxnWazzdQ636VGld0= rsa3072"
ED = "ssh-ed25519 AAAAC3NzaC1lZDI1NTE5AAAAIKfI0mqsZmgy7X6IThJ7atjT2/+SsjKh0QdqFoiowgSh ed"
EC384 = "ecdsa-sha2-nistp384 AAAAE2VjZHNhLXNoYTItbmlzdHAzODQAAAAIbmlzdHAzODQAAABhBP/e7OPmbTNE+EI38RrC0NfbWHo6TdaZgKkX6GHwG7JAoyYaxsoXCmwiD78vkrdSGr9HXnPxSO8FQvKbJhiz0MbDAdMh5cNTxDBc0CLFzdv0+G+DTzma9wYLdxkfrQqclQ== ec384"
DSA = "ssh-dss AAAAB3NzaC1kc3MAAACBAJ8aueoVm7ls80tL+nqnZxt+p18IPoHGldrZnMeQrS44tEZ1liPrb0URjLWl8vf5JJ28iKtdHKom3Vo/9dZOiMdu4P3dmD9NnGX2sFkMVqa23TzYfpeREYEZUc+m95numYduUJDn8Luf4OwYjo6XBCamktAOCmBu5rYoH5VPxJYtAAAAFQC7zYUp+bSqoS32PgeYxBFyja01mwAAAIB+ksazA/xFy2Bek2WZngY3yC3SDwb0IhUhjB4KBjLHVw5/B5f9am1ZDflNkUHkSHMPqAWYguOEuy/jNvdYNxQ4FzBlPmaEy959vwnoM2bAoy4AKOhlHB+4eYjeEQO2IxksKbKHzfT6cFB4x5/fiYrVtAV1Rc4PoAx1FvavRQWeSwAAAIEAlxfeqJrExvKPpdMwr1K16YpyV5eKVgYRwO/Qj+sGu6AKTY9kdf505GkVACJULACedzgL5wH3qxCyhGzS9Y6n2Z5vm/I+YLf3bKQPZd0gUpCaDLQ3zhlCXRr/XxotGu3eWpPwHDmc7ynUV+jE6iMT/qS37mMvNudJsAA945EMCeo= dsa"


def test_rsa_bits_and_fingerprint_match_ssh_keygen():
    k = sshkeys.parse_line(RSA2048, "/x", 1)
    assert k.algorithm == "rsa" and k.bits == 2048
    assert k.fingerprint == "SHA256:XYzXP8qInnJIUe4V/EMosCyXhMH8qM1+cq0mPf/7rVg"
    assert k.classically_weak and k.quantum_vulnerable


def test_rsa3072_is_not_classically_weak():
    k = sshkeys.parse_line(RSA3072)
    assert k.bits == 3072 and not k.classically_weak


def test_dsa_bits():
    k = sshkeys.parse_line(DSA)
    assert k.algorithm == "dsa" and k.bits == 1024 and k.classically_weak


def test_ed25519_and_ecdsa():
    assert sshkeys.parse_line(ED).bits == 256
    ec = sshkeys.parse_line(EC384)
    assert ec.algorithm == "ecdsa" and ec.bits == 384
    assert ec.fingerprint == "SHA256:q8tFnibr4CeqnU1pAJVlrhYxz2lcyW4ervm2zjeEERs"


def test_authorized_keys_options_with_quoted_spaces():
    line = 'from="10.0.0.0/8",command="echo \\"a b\\"" ' + ED
    k = sshkeys.parse_line(line, "/home/a/.ssh/authorized_keys", 3)
    assert k is not None and k.algorithm == "ed25519" and k.line == 3


def test_garbage_and_comments_are_skipped():
    assert sshkeys.parse_line("# ssh-rsa AAAA") is None
    assert sshkeys.parse_line("ssh-rsa !!!notbase64") is None
    assert sshkeys.parse_file("\n\n" + ED + "\nnonsense\n", "/f")[0].line == 3
