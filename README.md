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