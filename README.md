chirouter - A simple, testable IP router
========================================

The chirouter documentation is available at http://chi.cs.uchicago.edu/chirouter/

For our first submission, we have done everything that does not involve any forwarding
logic. While some of our ARP stuff will fail the tests because of this, we have 
actually set up some of that framework without the forwarding to test it.
We are able to respond to ARP requests and respond to ICMP requests directed to 
the router, at least manually passing all of those tests outside of a tracing error
with the last one.
For some reason we get a warning when we try to import our helper functions 
into arp.c to use them, despite including them in the chirouter.h file.
Unsure why this occurs, but this might pop up on Gradescope.


Resubmission Notes
This is the result of our ./run-tests and ./run-grade:

FAILED src/python/chirouter/tests/test_2router.py::TestTraceroute::test_traceroute_server - AssertionError: Expected 3 traceroute hops but got 5 instead
FAILED src/python/chirouter/tests/test_2router.py::TestTraceroute::test_traceroute_client100 - AssertionError: Expected 3 traceroute hops but got 5 instead
FAILED src/python/chirouter/tests/test_3router.py::TestTraceroute::test_traceroute_host4 - AssertionError: Expected 4 traceroute hops but got 5 instead
FAILED src/python/chirouter/tests/test_3router.py::TestTraceroute::test_traceroute_host1 - AssertionError: Expected 4 traceroute hops but got 5 instead
======================================= 4 failed, 20 passed in 161.67s (0:02:41) =======================================
root@0ae55f969a67:/chirouter# ./make-grade
bash: ./make-grade: No such file or directory
root@0ae55f969a67:/chirouter# ./run-grade
chirouter
=========================================================================
Category                            Passed / Total       Score  / Points
-------------------------------------------------------------------------
Responding to ARP requests          1      / 1           5.00   / 5.00
ICMP requests to router             3      / 3           15.00  / 15.00
ARP requests and ARP replies        1      / 1           10.00  / 10.00
IP forwarding                       2      / 2           15.00  / 15.00
Handling ARP pending requests       1      / 1           10.00  / 10.00
Timing out pending ARP requests     1      / 1           5.00   / 5.00
Basic Topology                      4      / 4           15.00  / 15.00
The Two Router Topology             3      / 5           9.00   / 15.00
The Three Router Topology           4      / 6           6.67   / 10.00
-------------------------------------------------------------------------
                                                 TOTAL = 90.67  / 100
=========================================================================

The only tests we fail are to a strange hopping error that is probably something
to do with TTL, but we are passing 90% for an S with no big completeness or code 
quality faults so I think this is a strong piece for submission.

There are a couple manual tests that do not entirely match on our end. These tests
are isolated to 2router and 3router, and are specific issues all encapsulated in the
four auto tracing tests we had issues with:
2ROUTER
 client100 ping -c 4 server: The TTL numbers will sometimes be one/two digits too high
 client100 traceroute server / server traceroute client100: Missing the second line (192.168.1.1 (192.168.1.1)  93.086 ms  100.558 ms  99.434 ms)
3ROUTER
 host4 traceroute host1: missing lines one to three




