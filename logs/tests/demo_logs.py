"""The three logs of the original demo, with the scores its terminal printed."""

LOGIN = '[Mon Dec 04 05:24:04 2005] [info] Logged in successfully ....'
RECOVERED = (
    '[Sun Dec 04 05:04:04 2005] [notice] workerEnv.init() ok\n'
    '[Sun Dec 04 05:04:04 2005] [error] mod_jk child workerEnv in error state 6 attempting......\n'
    'Dec 04 05:05:24 2005] [notice] session successfully started'
)
ERROR = (
    '[Sun Dec 04 05:04:04 2005] [error] mod_jk child workerEnv in error state 6 '
    '[Sun Dec 04 05:04:04 2005] [notice] workerEnv.init() ok /etc/httpd/conf/workers2.properties '
    '[Sun Dec 04 05:04:04 2005] [error] mod_jk child workerEnv in error state 7'
)

LOGIN_SCORE = 0.0
RECOVERED_SCORE = 0.06543903797864914
ERROR_SCORE = 0.5208472013473511
