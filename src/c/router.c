/*
 *  chirouter - A simple, testable IP router
 *
 *  This module contains the actual functionality of the router.
 *  When a router receives an Ethernet frame, it is handled by
 *  the chirouter_process_ethernet_frame() function.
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

#include <stdio.h>
#include <assert.h>

#include <string.h>
#include <stdlib.h>

#include "chirouter.h"
#include "arp.h"
#include "utils.h"
#include "utlist.h"

// Constants
uint8_t ICMPCODE_NA = 0x04; // When ICMPCODE does not exist for this type and isn't needed

// Helper function declaration
/*
 *   Handles ARP messages
 *   The frame must be an ARP request.
 *
 *   Parameters:
 *   ctx: chirouter context
 *   frame: ethernet frame`
 */
int arp_handler(chirouter_ctx_t *ctx, ethernet_frame_t *frame);

/*
 *   Handles IP messages
 *   The frame must be an IP message.
 *
 *   Parameters:
 *   ctx: chirouter context
 *   frame: ethernet frame
 */
int ip_handler(chirouter_ctx_t *ctx, ethernet_frame_t *frame);

/*
 *   Handles ICMP messages
 *   The frame must be an ICMP message.
 *
 *   Parameters:
 *   ctx: chirouter context
 *   frame: ethernet frame
 *   icmp_type: type of ICMP message
 *   icmp_code: code of ICMP message
 */
int icmp_handler(chirouter_ctx_t *ctx, ethernet_frame_t *frame, uint8_t icmp_type, uint8_t icmp_code);



// Helper functions
int arp_handler(chirouter_ctx_t *ctx, ethernet_frame_t *frame)
{

    // logging for debugging
    chilog(DEBUG, "ARP handler called");

    /* Accessing an ARP message */ 
    arp_packet_t* arp = (arp_packet_t*) (frame->raw + sizeof(ethhdr_t));
    ethhdr_t *ethhdr = (ethhdr_t *)frame->raw;

    //chirouter_arpcache_entry_t *entry = chirouter_arp_cache_lookup(ctx, &arp->target_ip);
    
    // check arp->opcode for request or reply
    uint16_t opcode = htons(arp->op); //check htons
    if (opcode == ARP_OP_REQUEST)
    {
        // if (entry == NULL)
        // {
        //     // ignore for now, this will have to do with cache lookups later
        // }
        

        // Step 1: check if the request is for the router
        uint32_t tpa = arp->tpa; 
        uint32_t ip = inet_addr(inet_ntoa(frame->in_interface->ip));

        if(tpa != ip)
        {
            chilog(DEBUG, "Interface not found");
        }
        else
        {
           // For now we will just log that we have found the interface
            chilog(DEBUG, "This is for us");

            // make a new frame
            ethernet_frame_t *reply_frame = calloc(1,sizeof(ethernet_frame_t));
            reply_frame->length = sizeof(ethhdr_t) + sizeof(arp_packet_t);
            reply_frame->raw = calloc(1, reply_frame->length);
            ethhdr_t *reply_ethhdr = (ethhdr_t *)reply_frame->raw;
            arp_packet_t *reply_arp = (arp_packet_t *)(reply_frame->raw + sizeof(ethhdr_t));

            // fill in ethhdr
            memcpy(reply_ethhdr->dst, ethhdr->src, 6);
            memcpy(reply_ethhdr->src, frame->in_interface->mac, 6);
            reply_ethhdr->type = htons(ETHERTYPE_ARP);

            // fill in arp
            reply_arp->hrd = htons(ARP_HRD_ETHERNET);
            reply_arp->pro = htons(ETHERTYPE_IP);
            reply_arp->hln = 6;
            reply_arp->pln = 4;
            reply_arp->op = htons(ARP_OP_REPLY);
            memcpy(reply_arp->sha, frame->in_interface->mac , 6);
            memcpy(reply_arp->tha, arp->sha , 6);
            reply_arp->spa = inet_addr(inet_ntoa(frame->in_interface->ip));
            reply_arp->tpa = arp->spa;
            
            // Am I cooking or did I burn the entire kitchen down?:
            chilog_arp(DEBUG, reply_arp, LOG_OUTBOUND);

            // Send the frame
            chirouter_send_frame(ctx, frame->in_interface, reply_frame->raw, reply_frame->length);

            return 0;
        }
        

        // Step 2: if not, check if the request is for another host in the same subnet
        // Step 3: if not, try to forward the request
        // Step 4: if not, send an ICMP message
        

        // Luke, thanks for the code! It saved me counltess hours of figuring out how to send frames.

        // send ARP reply:
        // make a new frame
        // ethernet_frame_t *reply_frame = calloc(1,sizeof(ethernet_frame_t));
        // reply_frame->length = sizeof(ethhdr_t) + sizeof(arp_packet_t);
        // reply_frame->raw = calloc(1, reply_frame->length);
        // ethhdr_t *reply_ethhdr = (ethhdr_t *)reply_frame->raw;
        // arp_packet_t *reply_arp = (arp_packet_t *)(reply_frame->raw + sizeof(ethhdr_t));

        // // fill in ethhdr
        // memcpy(reply_ethhdr->dst, ethhdr->src, 6);
        // memcpy(reply_ethhdr->src, frame->in_interface->mac, 6);
        // reply_ethhdr->type = htons(ETHERTYPE_ARP);

        // // fill in arp
        // reply_arp->hrd = htons(ARP_HRD_ETHERNET);
        // reply_arp->pro = htons(ETHERTYPE_IP);
        // reply_arp->hln = 6;
        // reply_arp->pln = 4;
        // reply_arp->op = htons(ARP_OP_REPLY);
        // // ...

        // send frame
        // chirouter_send_frame(ctx, frame->in_interface, reply_frame->raw, reply_frame->length);
    }
    else if (opcode == ARP_OP_REPLY)
    {
        // add to ARP cache
        pthread_mutex_lock(&ctx->lock_arp);
        chirouter_arpcache_entry_t *entry = calloc(1, sizeof(chirouter_arpcache_entry_t));
        // get the ip and mac from the arp packet
        // miust case the ip which is uint32_t to a struct in_addr
        struct in_addr sender_ip = {arp->spa};
        chirouter_arp_cache_add(ctx, &sender_ip, arp->sha);
        // check if there are any pending requests for this ip
        // if so, forward the withheld frames
        chirouter_pending_arp_req_t *pending_req = chirouter_arp_pending_req_lookup(ctx, &sender_ip);
        if (pending_req != NULL)
        {
            // forward withheld frames for the pending request
            withheld_frame_t *withheld_frame = pending_req->withheld_frames;
            // withheld frames stored as a linked list inside of a pending_arp_req_t
            // so must iterate through the list and send each frame until at a null frame (end of list)
            while (withheld_frame != NULL)
            {
                // chirouter_send_frame(chirouter_ctx_t *ctx, chirouter_interface_t *iface, uint8_t *msg, size_t len);
                chirouter_send_frame(ctx, pending_req->out_interface, withheld_frame->frame->raw, withheld_frame->frame->length);
                withheld_frame = withheld_frame->next;
            }
            // remove the pending arp request from the pending arp request list
            // (note: does free frames remove the frames from the list?)
            chirouter_arp_pending_req_free_frames(pending_req);
        }

        pthread_mutex_unlock(&ctx->lock_arp);

    }

    return 0; // TODO: Replace dummy return value with a meaningful one
}

int ip_handler(chirouter_ctx_t *ctx, ethernet_frame_t *frame)
{
    // router interface from ctx:
    chirouter_interface_t *router_interface = ctx->interfaces;
    // check if the frame is for the router

    ethhdr_t *ethhdr = (ethhdr_t *)frame->raw;
    uint8_t *frame_dest = ethhdr->dst;

    if (1) // TODO: fix the condition so it properly checks the frame
    {
        // the dest frame matches the interface is was received on

        // check IP header
        iphdr_t *iphdr = (iphdr_t *)(frame->raw + sizeof(ethhdr_t));
        uint16_t iphdr_len = iphdr->ihl * 4;
        uint16_t iphdr_checksum = iphdr->cksum;
        uint16_t iphdr_id = htons(iphdr->id);
        uint16_t iphdr_flags = htons(iphdr->off);
        uint8_t iphdr_ttl = iphdr->ttl;
        uint8_t iphdr_protocol = iphdr->proto;
        //struct in_addr iphdr_src = iphdr->src;
        //struct in_addr iphdr_dst = iphdr->dst;

        // check TTL
        if (iphdr_ttl == 0)
        {
            icmp_handler(ctx, frame, ICMPTYPE_TIME_EXCEEDED, ICMPCODE_NA);
        }

        // check protocol
        if (iphdr_protocol == IPPROTO_ICMP)
        {
            // check if request or reply
            icmp_handler(ctx, frame, ICMPTYPE_ECHO_REPLY, ICMPCODE_NA);
        }
        else if (iphdr_protocol == IPPROTO_TCP ||iphdr_protocol == IPPROTO_UDP)
        {
            icmp_handler(ctx, frame, ICMPTYPE_DEST_UNREACHABLE, ICMPCODE_DEST_PORT_UNREACHABLE);
        }
        else
        {
            icmp_handler(ctx, frame, ICMPTYPE_DEST_UNREACHABLE, ICMPCODE_DEST_PROTOCOL_UNREACHABLE);
        }
    } else {
        // check if the frame is for another host, either in the same subnet or not:
        // 1: check if the frame's dest ip matches one of the ip addresses of the router
        int dest_found = 0;
        int idx = 0;
        while (idx < ctx->num_interfaces)
        {
            if (1) //frame_dest == ctx->interfaces[idx].ip) // built-in func for comparison?
            {
                dest_found = 1;
                icmp_handler(ctx, frame, ICMPTYPE_DEST_UNREACHABLE, ICMPCODE_DEST_HOST_UNREACHABLE);
                break;
            }
            idx++;
        }
        // 2: try to forward the frame
        if (!dest_found)
        {   
            int route_found = 0;
            chirouter_rtable_entry_t entry;
            idx = 0;
            while (idx < ctx->num_rtable_entries)
            {
                entry = ctx->routing_table[idx];

                // handle longest prefix matching for multiple mask matches 

                idx++;
            }
            if (!route_found)
            {
                icmp_handler(ctx, frame, ICMPTYPE_DEST_UNREACHABLE, ICMPCODE_DEST_HOST_UNREACHABLE);
            }
        }
    }

    return 0;
}

int icmp_handler(chirouter_ctx_t *ctx, ethernet_frame_t *frame, uint8_t icmp_type, uint8_t icmp_code)
{
    // get needed info from the frame 
    iphdr_t *iphdr = (iphdr_t *)(frame->raw + sizeof(ethhdr_t));
    uint8_t iphdr_len = iphdr->ihl * 4;
    //uint16_t iphdr_len = htons(iphdr->tot_len);
    uint16_t iphdr_id = htons(iphdr->id);
    uint16_t iphdr_off = htons(iphdr->off);
    uint8_t iphdr_ttl = iphdr->ttl;
    uint8_t iphdr_protocol = iphdr->proto;
    //struct in_addr iphdr_src = iphdr->src;
    //struct in_addr iphdr_dst = iphdr->dst;

    // create the icmp_packet_t struct
    icmp_packet_t *icmp_to_send = (icmp_packet_t *)(frame->raw + sizeof(ethhdr_t) + iphdr_len);
    icmp_to_send->type = icmp_type;
    if (icmp_code != ICMPCODE_NA)
    {
        // set the code as uint8_t
        icmp_to_send->code = (uint8_t)icmp_code;
    }
    //icmp_to_send->chksum = 0;
    //icmp_to_send->chksum = checksum((uint16_t *)icmp_to_send, iphdr_len - sizeof(iphdr_t));

    if (icmp_type == ICMPTYPE_ECHO_REQUEST)
    {

    }
    else if (icmp_type == ICMPTYPE_ECHO_REPLY)
    {
        // ignore
    }
    else if (icmp_type == ICMPTYPE_DEST_UNREACHABLE)
    {
        // set up icmp_dest_unreach_t struct

    }
    else if (icmp_type == ICMPTYPE_TIME_EXCEEDED)
    {
        // set up icmp_time_exceeded_t struct

    }
    else
    {
        // ignore
    }

    // do stuff with the icmp packet...
    
    return 0; // TODO: Replace dummy return value with a meaningful one
}

/*
 * chirouter_process_ethernet_frame - Process a single inbound Ethernet frame
 *
 * This function will get called every time an Ethernet frame is received by
 * a router. This function receives the router context for the router that
 * received the frame, and the inbound frame (the ethernet_frame_t struct
 * contains a pointer to the interface where the frame was received).
 * Take into account that the chirouter code will free the frame after this
 * function returns so, if you need to persist a frame (e.g., because you're
 * adding it to a list of withheld frames in the pending ARP request list)
 * you must make a deep copy of the frame.
 *
 * chirouter can manage multiple routers at once, but does so in a single
 * thread. i.e., it is guaranteed that this function is always called
 * sequentially, and that there will not be concurrent calls to this
 * function. If two routers receive Ethernet frames "at the same time",
 * they will be ordered arbitrarily and processed sequentially, not
 * concurrently (and with each call receiving a different router context)
 *
 * ctx: Router context
 *
 * frame: Inbound Ethernet frame
 *
 * Returns:
 *   0 on success,
 *
 *   1 if a non-critical error happens
 *
 *   -1 if a critical error happens
 *
 *   Note: In the event of a critical error, the entire router will shut down and exit.
 *         You should only return -1 for issues that would prevent the router from
 *         continuing to run normally. Return 1 to indicate that the frame could
 *         not be processed, but that subsequent frames can continue to be processed.
 */
int chirouter_process_ethernet_frame(chirouter_ctx_t *ctx, ethernet_frame_t *frame)
{

    chilog(DEBUG, "----------------------------------- Processing Ethernet frame -----------------------------------");
    /*
        We will begin by getting all of the heders extracted,
        so that we can use them later as needed.
    */
    
    /* Accessing the Ethernet header */
    ethhdr_t* hdr = (ethhdr_t*) frame->raw;

    /* Accessing the IP header */
    iphdr_t* ip_hdr = (iphdr_t*) (frame->raw + sizeof(ethhdr_t));

    /* Accessing an ARP message */
    arp_packet_t* arp = (arp_packet_t*) (frame->raw + sizeof(ethhdr_t));

    /* Accessing an ICMP message */
    icmp_packet_t* icmp = (icmp_packet_t*) (frame->raw + sizeof(ethhdr_t) + sizeof(iphdr_t));


    // Eventually make helper functions for ARP msg, ICMP msg, IP msg, etc.

    // use chirouter_send_ethernet_frame to send frames in this function

    ethhdr_t *ethhdr = (ethhdr_t *)frame->raw;
    uint16_t ethertype = htons(ethhdr->type); //maybe ntohs here 

    if (ethertype == ETHERTYPE_ARP)
    {
        // Logging the arp frame
        chilog(DEBUG, "Processing incoming ARP frame");
        chilog_arp(DEBUG, arp, LOG_INBOUND);

        arp_handler(ctx, frame);
    }
    else if (ethertype == ETHERTYPE_IP || ethertype == ETHERTYPE_IPV6)
    {
        // Logging the ip frame
        chilog(DEBUG, "Processing incoming IP frame");
        chilog_ip(DEBUG, ip_hdr, LOG_INBOUND);

        ip_handler(ctx, frame);
    }
    else
    {
        // TODO: Add logging for unknown ethertype and ICMP frames
        chilog(DEBUG, "We do not support these frames");        
    }


    chilog(DEBUG, "-------------------------------------------------------------------------------------------------");

    return 0;
}


