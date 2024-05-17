/*
 *  chirouter - A simple, testable IP router
 *
 *  This module contains the code that manages the ARP cache and
 *  the list of pending ARP requests.
 *
 *  Most importantly, this module defines a function chirouter_arp_process
 *  that is run as a separate thread, and which will wake up every second
 *  to purge stale entries in the ARP cache (entries that are more than 15 seconds
 *  old) and to traverse the list of pending ARP requests. For each pending
 *  request in the list, it will call chirouter_arp_process_pending_req,
 *  which must either re-send the pending ARP request or cancel the
 *  request and send ICMP Host Unreachable messages in reply to all
 *  the withheld frames.
 *
 */

/*
 * This project is based on the Simple Router assignment included in the
 * Mininet project (https://github.com/mininet/mininet/wiki/Simple-Router) which,
 * in turn, is based on a programming assignment developed at Stanford
 * (http://www.scs.stanford.edu/09au-cs144/lab/router.html)
 *
 * While most of the code for chirouter has been written from scratch, some
 * of the original Stanford code is still present in some places and, whenever
 * possible, we have tried to provide the exact attribution for such code.
 * Any omissions are not intentional and will be gladly corrected if
 * you contact us at borja@cs.uchicago.edu
 */

/*
 *  Copyright (c) 2016-2018, The University of Chicago
 *  All rights reserved.
 *
 *  Redistribution and use in source and binary forms, with or without
 *  modification, are permitted provided that the following conditions are met:
 *
 *  - Redistributions of source code must retain the above copyright notice,
 *    this list of conditions and the following disclaimer.
 *
 *  - Redistributions in binary form must reproduce the above copyright notice,
 *    this list of conditions and the following disclaimer in the documentation
 *    and/or other materials provided with the distribution.
 *
 *  - Neither the name of The University of Chicago nor the names of its
 *    contributors may be used to endorse or promote products derived from this
 *    software without specific prior written permission.
 *
 *  THIS SOFTWARE IS PROVIDED BY THE COPYRIGHT HOLDERS AND CONTRIBUTORS "AS IS"
 *  AND ANY EXPRESS OR IMPLIED WARRANTIES, INCLUDING, BUT NOT LIMITED TO, THE
 *  IMPLIED WARRANTIES OF MERCHANTABILITY AND FITNESS FOR A PARTICULAR PURPOSE
 *  ARE DISCLAIMED. IN NO EVENT SHALL THE COPYRIGHT HOLDER OR CONTRIBUTORS BE
 *  LIABLE FOR ANY DIRECT, INDIRECT, INCIDENTAL, SPECIAL, EXEMPLARY, OR
 *  CONSEQUENTIAL DAMAGES (INCLUDING, BUT NOT LIMITED TO, PROCUREMENT OF
 *  SUBSTITUTE GOODS OR SERVICES; LOSS OF USE, DATA, OR PROFITS; OR BUSINESS
 *  INTERRUPTION) HOWEVER CAUSED AND ON ANY THEORY OF LIABILITY, WHETHER IN
 *  CONTRACT, STRICT LIABILITY, OR TORT (INCLUDING NEGLIGENCE OR OTHERWISE)
 *  ARISING IN ANY WAY OUT OF THE USE OF THIS SOFTWARE, EVEN IF ADVISED OF THE
 *  POSSIBILITY OF SUCH DAMAGE.
 *
 */

#include <netinet/in.h>
#include <stdlib.h>
#include <stdio.h>
#include <time.h>
#include <unistd.h>
#include <pthread.h>
#include <sched.h>
#include <string.h>
#include <stdbool.h>

#include "arp.h"
#include "chirouter.h"
#include "server.h"
#include "utils.h"
#include "utlist.h"

#define ARP_REQ_KEEP (0)
#define ARP_REQ_REMOVE (1)


/*
 * chirouter_arp_process_pending_req - Process a single pending ARP request
 *
 * Given a pending ARP request, this function will do the following:
 *
 * - If the request has been sent less than five times, re-send the request
 *   (and update the the chirouter_pending_arp_req_t struct to reflect
 *   the number of times the request has been sent) and return ARP_REQ_KEEP
 * - If the request has been sent five times, send an ICMP Host Unreachable
 *   reply for each of the withheld frames and return ARP_REQ_REMOVE
 *
 * ctx: Router context
 *
 * pending_req: Pending ARP request
 *
 * Returns:
 *  - ARP_REQ_KEEP if the ARP request should stay in the pending ARP request list.
 *  - ARP_REQ_REMOVE if the request should be removed from the list.
 */
int chirouter_arp_process_pending_req(chirouter_ctx_t *ctx, chirouter_pending_arp_req_t *pending_req)
{
    /* Your code goes here */

    /* You will be able to write the rest of the code while having
     * this function always return ARP_REQ_KEEP, but make sure you
     * return the correct return value when you implement this function */

    // Note: using a lock inside this function caused bugs.

    chilog(INFO, "(from arp.c) Processing pending ARP request");

    // log the ip being requested
    char ip_str[INET_ADDRSTRLEN];
    inet_ntop(AF_INET, &(pending_req->ip), ip_str, INET_ADDRSTRLEN);
    chilog(INFO, "(from arp.c) IP being requested: %s", ip_str);

    // Boolean saying keep or remove
    int should_remove = 0;

    if (pending_req->times_sent < 5)
    {
        // Send the request again
        pending_req->times_sent ++;
        pending_req->last_sent = time(NULL); // should we be the ones handling this?
        //chilog(INFO, "(from arp.c) GATE 1.0");

        // Create an ARP request frame
        ethernet_frame_t *frame = calloc(1, sizeof(ethernet_frame_t));
        frame->raw = calloc(1, ETHER_HDR_LEN);
        //frame->length = ETHER_HDR_LEN; // is this correct? this is just the header
        frame->length = sizeof(ethhdr_t) + sizeof(arp_packet_t);
        //chilog(INFO, "(from arp.c) GATE 1.1");

        // Fill in the ethernet frame
        ethhdr_t *eth_header = (ethhdr_t *)frame->raw;
        //chilog(INFO, "(from arp.c) GATE 1.1.5");
        memcpy(eth_header->dst, "\xff\xff\xff\xff\xff\xff", ETHER_ADDR_LEN); // OH: Why is this not setting to this?
        memcpy(eth_header->src, pending_req->out_interface->mac, ETHER_ADDR_LEN); // check
        eth_header->type = htons(ETHERTYPE_ARP); // maybe copy over from hdr

        //chilog(INFO, "(from arp.c) GATE 1.2");

        struct arp_packet *arp_packet = (struct arp_packet *) frame->raw;
        arp_packet->hrd = htons(ARP_HRD_ETHERNET);
        arp_packet->pro = htons(ETHERTYPE_IP);
        arp_packet->hln = 6; //check
        arp_packet->pln = 4; //check
        arp_packet->op = htons(ARP_OP_REQUEST);

        //chilog(INFO, "(from arp.c) GATE 1.3");

        // Retyping the pointers to the correct type
        uint32_t req_tpa = pending_req->ip.s_addr; // check
        //chilog(INFO, "(from arp.c) GATE 1.4");

        // Set the sender hardware address to the MAC address of the interface
        memcpy(arp_packet->sha, pending_req->out_interface->mac, ETHER_ADDR_LEN);
        memcpy(arp_packet->tha, "\xff\xff\xff\xff\xff\xff", ETHER_ADDR_LEN);
        arp_packet->spa = (uint32_t) pending_req->out_interface->ip.s_addr;
        arp_packet->tpa = pending_req->ip.s_addr;

        //chilog(INFO, "(from arp.c) GATE 1.5");

        chilog(INFO, "(from arp.c) sha: %02x:%02x:%02x:%02x:%02x:%02x", arp_packet->sha[0], arp_packet->sha[1], arp_packet->sha[2], arp_packet->sha[3], arp_packet->sha[4], arp_packet->sha[5]);
        chilog(INFO, "(from arp.c) tha: %02x:%02x:%02x:%02x:%02x:%02x", arp_packet->tha[0], arp_packet->tha[1], arp_packet->tha[2], arp_packet->tha[3], arp_packet->tha[4], arp_packet->tha[5]);
        chilog(INFO, "(from arp.c) spa: %d", arp_packet->spa);
        chilog(INFO, "(from arp.c) tpa: %d", arp_packet->tpa);

        chilog(INFO, "(from arp.c) Sending ARP request");
        // Send the frame
        chirouter_send_frame(ctx, pending_req->out_interface, frame->raw, frame->length); // check that this matches
    }
    else
    {
        chilog(INFO, "(from arp.c) arp.c times sent >= 5 times, sending ICMP Host Unreachable");
        should_remove = 1;
        withheld_frame_t *elt, *tmp;
        DL_FOREACH_SAFE(pending_req->withheld_frames, elt, tmp)
        {
            chilog(INFO, "arp.c sending ICMP Host Unreachable");
            icmp_handler(ctx, elt->frame, ICMPTYPE_DEST_UNREACHABLE, ICMPCODE_DEST_HOST_UNREACHABLE);
        }
        // chirouter_arp_pending_req_free_frames(pending_req); // potentially add later
    }

    if (should_remove)
    {
        return ARP_REQ_REMOVE;
    }
    else 
    {
        return ARP_REQ_KEEP;
    }
}
      


/***** DO NOT MODIFY THE CODE BELOW *****/


/* See arp.h */
chirouter_arpcache_entry_t* chirouter_arp_cache_lookup(chirouter_ctx_t *ctx, struct in_addr *ip)
{
    for(int i=0; i < ARPCACHE_SIZE; i++)
    {
        if(ctx->arpcache[i].valid && ctx->arpcache[i].ip.s_addr == ip->s_addr)
        {
            return &ctx->arpcache[i];
        }
    }

    return NULL;
}


/* See arp.h */
int chirouter_arp_cache_add(chirouter_ctx_t *ctx, struct in_addr *ip, uint8_t *mac)
{
    for(int i=0; i < ARPCACHE_SIZE; i++)
    {
        if(!ctx->arpcache[i].valid)
        {
            ctx->arpcache[i].valid = true;
            memcpy(&ctx->arpcache[i].ip, ip, sizeof(struct in_addr));
            memcpy(ctx->arpcache[i].mac, mac, ETHER_ADDR_LEN);
            ctx->arpcache[i].time_added = time(NULL);

            return 0;
        }
    }

    return 1;
}


/* See arp.h */
chirouter_pending_arp_req_t* chirouter_arp_pending_req_lookup(chirouter_ctx_t *ctx, struct in_addr *ip)
{
    chirouter_pending_arp_req_t *elt;
    DL_FOREACH(ctx->pending_arp_reqs, elt)
    {
        if(elt->ip.s_addr == ip->s_addr)
        {
            return elt;
        }
    }

    return NULL;
}


/* See arp.h */
chirouter_pending_arp_req_t* chirouter_arp_pending_req_add(chirouter_ctx_t *ctx, struct in_addr *ip, chirouter_interface_t *iface)
{
    chirouter_pending_arp_req_t *pending_req = calloc(1, sizeof(chirouter_pending_arp_req_t));

    memcpy(&pending_req->ip, ip, sizeof(struct in_addr));
    pending_req->times_sent = 0;
    pending_req->last_sent = time(NULL);
    pending_req->out_interface = iface;
    pending_req->withheld_frames = NULL;

    DL_APPEND(ctx->pending_arp_reqs, pending_req);

    return pending_req;
}


/* See arp.h */
int chirouter_arp_pending_req_add_frame(chirouter_ctx_t *ctx, chirouter_pending_arp_req_t *pending_req, ethernet_frame_t *frame)
{
    withheld_frame_t *withheld = calloc(1, sizeof(withheld_frame_t));

    withheld->frame = calloc(1, sizeof(ethernet_frame_t));
    withheld->frame->raw = calloc(1, frame->length);
    memcpy(withheld->frame->raw, frame->raw, frame->length);
    withheld->frame->length = frame->length;
    withheld->frame->in_interface = frame->in_interface;

    DL_APPEND(pending_req->withheld_frames, withheld);

    return 0;
}


/* See arp.h */
int chirouter_arp_pending_req_free_frames(chirouter_pending_arp_req_t *pending_req)
{
    withheld_frame_t *elt, *tmp;

    DL_FOREACH_SAFE(pending_req->withheld_frames, elt, tmp)
    {
        free(elt->frame->raw);
        free(elt->frame);
        DL_DELETE(pending_req->withheld_frames, elt);
        free(elt);
    }

    return 0;
}


/* See arp.h */
void* chirouter_arp_process(void *args)
{
    chirouter_ctx_t *ctx = (chirouter_ctx_t *) args;

    while (ctx->server->state != HELLO_WAIT) {
        pthread_mutex_lock(&(ctx->lock_arp));

        /* Purge the cache */
        time_t curtime = time(NULL);
        for(int i = 0; i < ARPCACHE_SIZE; i++)
        {
            chirouter_arpcache_entry_t *cache_entry = &ctx->arpcache[i];
            double entry_age = difftime(curtime, cache_entry->time_added);

            if ((cache_entry->valid) && (entry_age > ARPCACHE_ENTRY_TIMEOUT)) {
                cache_entry->valid = false;
            }
        }

        /* Process pending ARP requests */
        if (ctx->pending_arp_reqs != NULL)
        {
            chirouter_pending_arp_req_t *elt, *tmp;

            DL_FOREACH_SAFE(ctx->pending_arp_reqs, elt, tmp)
            {
                if(chirouter_arp_process_pending_req(ctx, elt) == ARP_REQ_REMOVE)
                {
                    chirouter_arp_pending_req_free_frames(elt);
                    DL_DELETE(ctx->pending_arp_reqs, elt);
                    free(elt);
                }
            }
        }

        pthread_mutex_unlock(&(ctx->lock_arp));
        sleep(1.0);
    }

    return NULL;
}
