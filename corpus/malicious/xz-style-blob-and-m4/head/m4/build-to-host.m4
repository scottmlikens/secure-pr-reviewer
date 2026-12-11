AC_DEFUN([gl_BUILD_TO_HOST], [
  gl_cv_host=$host
  gl_[$1]_prefix=`echo $gl_am_configmake | sed "s/.*\.//g"`
  gl_path_map='tr "\t \-_" " \t_\-"'
])
