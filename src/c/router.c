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
 *   Handles creation and sending of ICMP messages. The type and the code of the ICMP message must be provided.
 *   The frame must be an ICMP message.
 *
 *   Parameters:
 *   ctx: chirouter context
 *   frame: ethernet frame
 *   icmp_type: type of ICMP message
 *   icmp_code: code of ICMP message
 */
int icmp_handler(chirouter_ctx_t *ctx, ethernet_frame_t *frame, uint8_t icmp_type, uint8_t icmp_code);



// Helper functions (headers listed above)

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

        chilog(DEBUG, "ARP request received!!! 645");

        //  checking that the requested IP address matches the router interface’s IP address
        //  if it does, the router should respond with an ARP reply
        // Because the destination MAC address of ARP requests is set to the broadcast address, you will receive ARP requests that may not be intended for the router.
        // You need to check the IP address in the ARP request itself to determine whether to reply to the ARP request.

        // struct in_addr target_ip = {arp->tpa};
        // struct in_addr router_ip = frame->in_interface->ip;
        // uint32_t general_dest_address = frame->in_interface->ip.s_addr & target_ip.s_addr;
        // // chilog the target ip and router ip
        // chilog(INFO, "Target IP: %s", inet_ntoa(target_ip));
        // chilog(INFO, "Router IP: %s", inet_ntoa(router_ip));
        // // chilog the general dest address
        // chilog(INFO, "General Dest Address: %s", inet_ntoa(*(struct in_addr *)&general_dest_address));

        if (arp->tpa == frame->in_interface->ip.s_addr)
        {
            chilog(DEBUG, "THE MUSTARD OF PLEASURE");

           // For now we will just log that we have found the interface
            chilog(DEBUG, "arpreq ? This is for us");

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

            chilog_arp(DEBUG, reply_arp, LOG_OUTBOUND);

            // Send the frame
            chirouter_send_frame(ctx, frame->in_interface, reply_frame->raw, reply_frame->length);
            

            return 0;
        }
        else
        {
            chilog(DEBUG, "THE MUSTARD OF PLEASURE");
            chilog(DEBUG, "arpreq ? This is not for us");
            return 0;
        }
        
    }
    else if (opcode == ARP_OP_REPLY)
    {
        // TODO: see how spaced how the lock and unlock should be

        // add to ARP cache
        chilog(DEBUG, "Locking the ARP cache from ARP handler.");
        pthread_mutex_lock(&ctx->lock_arp);
        chirouter_arpcache_entry_t *entry = calloc(1, sizeof(chirouter_arpcache_entry_t));

        // get the ip and mac from the arp packet
        // miust case the ip which is uint32_t to a struct in_addr
        struct in_addr sender_ip = {arp->spa};
        chirouter_arp_cache_add(ctx, &sender_ip, arp->sha);
        // chilog the sender ip and mac
        chilog(INFO, "Sender IP: %s", inet_ntoa(sender_ip));
        chilog(INFO, "Sender MAC: %02x:%02x:%02x:%02x:%02x:%02x", arp->sha[0], arp->sha[1], arp->sha[2], arp->sha[3], arp->sha[4], arp->sha[5]);

        // check if there are any pending requests for this ip
        // if so, forward the withheld frames
        chirouter_pending_arp_req_t *pending_req = chirouter_arp_pending_req_lookup(ctx, &sender_ip);
        if (pending_req != NULL)
        {
            chilog(DEBUG, "Pending ARP request found for this IP");

            // forward withheld frames for the pending request
            withheld_frame_t *withheld_frame = pending_req->withheld_frames;
            // withheld frames stored as a linked list inside of a pending_arp_req_t
            // so must iterate through the list and send each frame until at a null frame (end of list)
            while (withheld_frame != NULL)
            {
                // TODO: There is an issue in the forwarding of the withheld frames
                // The scr and dst fields are not being updted correctly
                chilog(DEBUG, "Forwarding withheld frame!!");
                // set the frames source and dest mac addresses
                ethhdr_t *withheld_ethhdr = (ethhdr_t *)withheld_frame->frame->raw;
                memcpy(withheld_ethhdr->src, frame->in_interface->mac, 6); // maybe change this
                memcpy(withheld_ethhdr->dst, arp->sha, 6);
                // chilog the src and dst
                chilog(INFO, "Withheld src: %02x:%02x:%02x:%02x:%02x:%02x", withheld_ethhdr->src[0], withheld_ethhdr->src[1], withheld_ethhdr->src[2], withheld_ethhdr->src[3], withheld_ethhdr->src[4], withheld_ethhdr->src[5]);
                chilog(INFO, "Withheld dst: %02x:%02x:%02x:%02x:%02x:%02x", withheld_ethhdr->dst[0], withheld_ethhdr->dst[1], withheld_ethhdr->dst[2], withheld_ethhdr->dst[3], withheld_ethhdr->dst[4], withheld_ethhdr->dst[5]);
                // check if the TTL of the IP datagram is 1:
                // get the TTL
                iphdr_t *iphdr_for_ttl = (iphdr_t *)(withheld_frame->frame->raw + sizeof(ethhdr_t));
                if (iphdr_for_ttl->ttl == 1) // try <=?
                {
                    chilog(DEBUG, "12345  TTL is 1. Sending ICMP TIME EXCEEDED");
                    chilog(DEBUG, "WOOPY GOOPY FLOOPY ZOOPY");
                    chilog(DEBUG, "WOOPY GOOPY FLOOPY ZOOPY");
                    chilog(DEBUG, "WOOPY GOOPY FLOOPY ZOOPY");
                    chilog(DEBUG, "WOOPY GOOPY FLOOPY ZOOPY");
                    chilog(DEBUG, "WOOPY GOOPY FLOOPY ZOOPY");
                    icmp_handler(ctx, withheld_frame->frame, ICMPTYPE_TIME_EXCEEDED, ICMPCODE_NA);
                }
                else
                {
                    // send the frame
                    // decrement the TTL of the IP datagram by one, recompute the IP header checksum, and forward the frame
                    iphdr_for_ttl->ttl -= 1;
                    iphdr_for_ttl->cksum = 0;
                    iphdr_for_ttl->cksum = cksum((void *)iphdr_for_ttl, iphdr_for_ttl->ihl * 4);

                    chirouter_send_frame(ctx, pending_req->out_interface, withheld_frame->frame->raw, withheld_frame->frame->length);
                }
                // send the frame
                // chirouter_send_frame(ctx, pending_req->out_interface, withheld_frame->frame->raw, withheld_frame->frame->length);
                withheld_frame = withheld_frame->next;
            }

            // remove the pending arp request from the pending arp request list
            chilog(DEBUG, "Removing pending ARP request from list.");
            chirouter_arp_pending_req_free_frames(pending_req);
            DL_DELETE(ctx->pending_arp_reqs, pending_req);

        }
        chilog(DEBUG, "Unlocking the ARP cache from ARP handler.");
        pthread_mutex_unlock(&ctx->lock_arp);
    }

    return 0;
}


int ip_handler(chirouter_ctx_t *ctx, ethernet_frame_t *frame)
{

    // logging for debugging
    chilog(DEBUG, "IP handler called");

    // router interface from ctx:
    chirouter_interface_t *router_interface = ctx->interfaces;
    // check if the frame is for the router

    ethhdr_t *ethhdr = (ethhdr_t *)frame->raw;

    // check IP header
    iphdr_t *iphdr = (iphdr_t *)(frame->raw + sizeof(ethhdr_t));
    uint16_t iphdr_len = iphdr->ihl * 4;
    uint16_t iphdr_checksum = iphdr->cksum;
    uint16_t iphdr_id = htons(iphdr->id);
    uint16_t iphdr_flags = htons(iphdr->off);
    
    uint8_t iphdr_ttl = iphdr->ttl;
    // chilog the TTL
    chilog(INFO, "* DANCING MONKEYS:  TTL: %d (this should increment)", iphdr_ttl);
    uint8_t iphdr_protocol = iphdr->proto;
    //struct in_addr iphdr_src = iphdr->src;
    //struct in_addr iphdr_dst = iphdr->dst;

    uint32_t interface_ip = frame->in_interface->ip.s_addr;
    uint32_t frame_dest_ip = iphdr->dst;
    // chilog the frame dest ip 
    chilog(INFO, "8888888888888888888 Frame Dest IP: %s", inet_ntoa(*(struct in_addr *)&frame_dest_ip));

    //chilog the ips ints 
    chilog(DEBUG, "Interface IP: %s", inet_ntoa(*(struct in_addr *)&interface_ip));
    chilog(DEBUG, "Frame Dest IP: %s", inet_ntoa(*(struct in_addr *)&frame_dest_ip));

    chilog(DEBUG, "123 Checking equality condition - on this interface?");
    // compare the ips by equality

    // if ((iphdr_protocol == IPPROTO_TCP ||iphdr_protocol == IPPROTO_UDP) && (iphdr_ttl == 1))
    // {
    //     chilog(DEBUG, "GOOPIE SNACKS");
    //     return icmp_handler(ctx, frame, ICMPTYPE_TIME_EXCEEDED, ICMPCODE_NA);

    // }

    if (interface_ip == frame_dest_ip)
    {
        chilog(DEBUG, "456 Equality condition: PASSED");
        // check TTL ONLY IN forwarding case
        // get an arp cache entry for the source ip
        //chirouter_arpcache_entry_t *check_entry = chirouter_arp_cache_lookup(ctx, &iphdr->src);
        // if (iphdr_ttl == 1)
        // {
        //     return icmp_handler(ctx, frame, ICMPTYPE_TIME_EXCEEDED, ICMPCODE_NA);
        // }

        // check protocol
        if (iphdr_protocol == IPPROTO_ICMP)
        {
            // check if request or reply
            return icmp_handler(ctx, frame, ICMPTYPE_ECHO_REPLY, ICMPCODE_NA);
        }
        else if (iphdr_protocol == IPPROTO_TCP ||iphdr_protocol == IPPROTO_UDP)
        {
            return icmp_handler(ctx, frame, ICMPTYPE_DEST_UNREACHABLE, ICMPCODE_DEST_PORT_UNREACHABLE);
        }
        else
        {
            return icmp_handler(ctx, frame, ICMPTYPE_DEST_UNREACHABLE, ICMPCODE_DEST_PROTOCOL_UNREACHABLE);
        }
    } else {
        chilog(DEBUG, "123 Checking equality condition - on diff interface in subnet?");
        // check if the frame is for another host, either in the same subnet or not:
        // 1: check if the frame's dest ip matches one of the ip addresses of the router
        int dest_found = 0;
        int idx = 0;
        while (idx < ctx->num_interfaces)
        {
            // convert ctx->interfaces[idx].ip to a uint32_t
            uint32_t curr_ip = ctx->interfaces[idx].ip.s_addr;

            if (frame_dest_ip == curr_ip)
            {
                dest_found = 1;
                chilog(DEBUG, "789 Equality condition: PASSED");
                icmp_handler(ctx, frame, ICMPTYPE_DEST_UNREACHABLE, ICMPCODE_DEST_HOST_UNREACHABLE);
                break;
            }
            idx++;
        }
        // 2: try to forward the frame
        if (!dest_found)
        {   
            chilog(DEBUG, "999 Will attempt to forward frame.");
            int route_found = 0;
            chirouter_rtable_entry_t entry;
            idx = 0;
            int largest_prefix_id = -1;
            uint32_t largest_prefix = 0;

            bool gateway_found = false;
            uint32_t gateway_ip = 0;
            while (idx < ctx->num_rtable_entries)
            {
                entry = ctx->routing_table[idx];

                //PRINT ALL DATA ABOUT THE ENTRY
                chilog(DEBUG, "Entry %d", idx);
                chilog(DEBUG, "Destination: %s", inet_ntoa(entry.dest));
                chilog(DEBUG, "Mask: %s", inet_ntoa(entry.mask));
                chilog(DEBUG, "Gateway: %s", inet_ntoa(entry.gw));
                chilog(DEBUG, "Metric: %d", entry.metric);



                // handle longest prefix matching for multiple mask matches

                // check that the dest ip is in the subnet
                uint32_t dest_ip = iphdr->dst;
                uint32_t general_dest_address = entry.mask.s_addr & dest_ip;
                

                 // if entry if the default route
                if (entry.dest.s_addr == 0)
                {
                    chilog(DEBUG, "Default route found");
                    route_found = 1;

                    if(largest_prefix == 0)
                    {
                        largest_prefix_id = idx;
                    }

                    // check if the entry has a gateway
                    if(entry.gw.s_addr != 0)
                    {
                        gateway_found = true;
                        gateway_ip = entry.gw.s_addr;
                    }
                }
                else if (general_dest_address == entry.dest.s_addr)
                {
                    chilog(DEBUG, "Destination IP is in the subnet");
                    // foward the frame using the gateway
                    
                    // count number of 1s in the mask
                    int mask_ones = 0;
                    uint32_t mask = entry.mask.s_addr;
                    while (mask)
                    {
                        mask_ones += mask & 1;
                        mask >>= 1;
                    }

                    // check if the mask is the largest prefix
                    if (mask_ones > largest_prefix)
                    {
                        largest_prefix = mask_ones;
                        largest_prefix_id = idx;
                    }

                    route_found = 1;

                    // check if the entry has a gateway
                    if(entry.gw.s_addr != 0)
                    {
                        gateway_found = true;
                        gateway_ip = entry.gw.s_addr;
                    }else
                    {
                        gateway_found = false;
                    }
                }
               
                idx++;
            }
            if (!route_found)
            {
                chilog(DEBUG, "No route found. Sending an ICMP DESTINATION UNREACHABLE");
                icmp_handler(ctx, frame, ICMPTYPE_DEST_UNREACHABLE, ICMPCODE_DEST_NET_UNREACHABLE);
            }else
            {
                chilog(DEBUG, "Forwarding frame along the largest prefix");
                chilog(DEBUG, "Largest prefix id: %d", largest_prefix_id);

                chilog(DEBUG, "Gateway found: %d", gateway_found);

                // check if the entry has a gateway
                // If it has a gateway then ARP request the MAC address of the gateway router
                // If it does not have a gateway then ARP request the MAC address of the destination IP

                chirouter_rtable_entry_t largest_prefix_entry = ctx->routing_table[largest_prefix_id];
                struct in_addr ip_to_lookup;

                if (largest_prefix_entry.gw.s_addr == 0)
                {
                    chilog(DEBUG, "Not a gateway. Using destination IP.");
                    ip_to_lookup.s_addr = frame_dest_ip;
                }
                else
                {
                    chilog(DEBUG, "Is a gateway. Using gateway IP.");
                    ip_to_lookup.s_addr = largest_prefix_entry.gw.s_addr;
                }

                // check if the MAC address is in the ARP cache
                pthread_mutex_lock(&ctx->lock_arp);
                chirouter_arpcache_entry_t *entry = chirouter_arp_cache_lookup(ctx, &ip_to_lookup);
                // chilog the ip to lookup
                chilog(INFO, "999999999999999999 IP to lookup: %s", inet_ntoa(ip_to_lookup));

                //pthread_mutex_unlock(&ctx->lock_arp);

                // chilog if the entry is found
                if (entry != NULL)
                {
                    chilog(DEBUG, "ARP entry found in cache.");
                }
                // if the entry is not in the ARP cache, then send an ARP request
                if (entry == NULL)
                {
                    // check if there is a pending ARP request for this IP
                    chilog(DEBUG, "Entry not in ARP cache. Checking for pending ARP requests");

                    //pthread_mutex_lock(&ctx->lock_arp);
                    chirouter_pending_arp_req_t *pending_req = chirouter_arp_pending_req_lookup(ctx, &ip_to_lookup);
                    //pthread_mutex_unlock(&ctx->lock_arp);

                    if (pending_req == NULL)
                    {
                        chilog(DEBUG, "ARP entry not found in cache. Making new request.");
                        //pthread_mutex_lock(&ctx->lock_arp);
                        chirouter_arp_pending_req_add(ctx, &ip_to_lookup, largest_prefix_entry.interface);
                        // chilog the ip to lookup
                        chilog(INFO, "(59 masterclasses from router) IP to lookup: %s", inet_ntoa(ip_to_lookup));
                    

                        chirouter_pending_arp_req_t *pending_req_reset = chirouter_arp_pending_req_lookup(ctx, &ip_to_lookup);
                        // add pending request to the list of withheld frames
                        chilog(DEBUG, "Adding withheld frame to pending request (#1)");
                        chirouter_arp_pending_req_add_frame(ctx, pending_req_reset, frame);


                    }
                    else
                    {
                        chilog(DEBUG, "ARP Request is already pending.");
                        // chirouter_arp_pending_req_add_frame(chirouter_ctx_t *ctx, chirouter_pending_arp_req_t *pending_req, ethernet_frame_t *frame);
                        //pthread_mutex_lock(&ctx->lock_arp);
                        chilog(DEBUG, "Adding withheld frame to pending request (#2)");
                        chirouter_arp_pending_req_add_frame(ctx, pending_req, frame);
                        //pthread_mutex_unlock(&ctx->lock_arp);
                    }
                }
                else
                {
                    chilog(DEBUG, "ARP entry found in cache. Forwarding frame to correct spot.");

                    // decrement the TTL of the IP datagram by one, recompute the IP header checksum, and forward the frame
                    iphdr->ttl -= 1;
                    iphdr->cksum = 0;
                    iphdr->cksum = cksum((void *)iphdr, iphdr_len);
                    // check if ttl is 1
                    if (iphdr->ttl == 1)
                    {
                        chilog(DEBUG, "54321  TTL is 1. Sending ICMP TIME EXCEEDED");
                        chilog(DEBUG, "FLOOPY GOOPY FLOOPY GOOPY");
                        chilog(DEBUG, "FLOOPY GOOPY FLOOPY GOOPY");
                        chilog(DEBUG, "FLOOPY GOOPY FLOOPY GOOPY");
                        chilog(DEBUG, "FLOOPY GOOPY FLOOPY GOOPY");
                        chilog(DEBUG, "FLOOPY GOOPY FLOOPY GOOPY");
                        icmp_handler(ctx, frame, ICMPTYPE_TIME_EXCEEDED, ICMPCODE_NA);
                    }
                    else
                    {
                        chilog(DEBUG, "Forwarding frame to gateway");
                        chirouter_interface_t *out_interface = largest_prefix_entry.interface;
                        ethhdr_t *out_ethhdr = (ethhdr_t *)frame->raw;
                        memcpy(out_ethhdr->src, out_interface->mac, 6);
                        memcpy(out_ethhdr->dst, entry->mac, 6);
                        chirouter_send_frame(ctx, out_interface, frame->raw, frame->length);
                    }
                }
                pthread_mutex_unlock(&ctx->lock_arp); // potentially remove later
            }
        }
    }

    return 0;
}

int icmp_handler(chirouter_ctx_t *ctx, ethernet_frame_t *frame, uint8_t icmp_type, uint8_t icmp_code)
{

    // define magic numbers
    int VERSION = 4;
    int IHL = 5;
    int TTL = 64;
    int TOS = 0;

    // Extract infromation from incoming frame
    ethhdr_t *income_ethhdr = (ethhdr_t *)frame->raw;
    iphdr_t *income_iphdr = (iphdr_t *)(frame->raw + sizeof(ethhdr_t));
    icmp_packet_t *income_icmp = (icmp_packet_t *)(frame->raw + sizeof(ethhdr_t) + sizeof(iphdr_t));
    
    unsigned int incoming_payload_len = ntohs(income_iphdr->len) - sizeof(iphdr_t) - ICMP_HDR_SIZE;

    // Manual crafting of sizes:
    // (not currently used) unsigned long icmp_echo_size = (sizeof(uint8_t) * (MAX_ECHO_PAYLOAD + 2) + sizeof(uint16_t) * 3);
    unsigned long icmp_dest_unreachable_size = (sizeof(uint8_t) * (sizeof(iphdr_t) + 10) + sizeof(uint16_t) * 3);
    unsigned long icmp_time_exceeded_size = (sizeof(uint8_t) * (sizeof(iphdr_t) + 10) + sizeof(uint16_t) + sizeof(uint32_t));

    // Step 1: decide which type of ICMP message to send
    if(icmp_type == ICMPTYPE_ECHO_REPLY)
    {

        // Sending an echo reply
        chilog(DEBUG, "Sending ICMP ECHO REPLY");

        // Step 2: create a new ethernet frame to send
        ethernet_frame_t *send_frame = calloc(1, sizeof(ethernet_frame_t));
        send_frame->length = sizeof(ethhdr_t) + sizeof(iphdr_t) + ICMP_HDR_SIZE + incoming_payload_len;
        send_frame->raw = calloc(1, send_frame->length);

        ethhdr_t *send_ethhdr = (ethhdr_t *)send_frame->raw;
        iphdr_t *send_iphdr = (iphdr_t *)(send_frame->raw + sizeof(ethhdr_t));
        icmp_packet_t *send_icmp = (icmp_packet_t *)(send_frame->raw + sizeof(ethhdr_t) + sizeof(iphdr_t));


        // Step 3: fill in ethhdr
        send_ethhdr->type = htons(ETHERTYPE_IP);
        memcpy(send_ethhdr->src, frame->in_interface->mac, 6);
        memcpy(send_ethhdr->dst, income_ethhdr->src , 6);
        chilog(INFO, "913: Send src: %02x:%02x:%02x:%02x:%02x:%02x", send_ethhdr->src[0], send_ethhdr->src[1], send_ethhdr->src[2], send_ethhdr->src[3], send_ethhdr->src[4], send_ethhdr->src[5]);
        chilog(INFO, "913: Send dst: %02x:%02x:%02x:%02x:%02x:%02x", send_ethhdr->dst[0], send_ethhdr->dst[1], send_ethhdr->dst[2], send_ethhdr->dst[3], send_ethhdr->dst[4], send_ethhdr->dst[5]);



        // Step 4: fill in iphdr
        send_iphdr->version = VERSION;
        send_iphdr->ihl = IHL;
        send_iphdr->tos = TOS; // default value
        send_iphdr->len = income_iphdr->len;
        send_iphdr->id = income_iphdr->id;
        send_iphdr->off = income_iphdr->off;
        send_iphdr->ttl = TTL; // default value
        send_iphdr->proto = IPPROTO_ICMP;
        send_iphdr->cksum = 0;
        send_iphdr->src = income_iphdr->dst;
        send_iphdr->dst = income_iphdr->src;
        // chilog the src and dst
        chilog(INFO, "913: Send src: %s", inet_ntoa(*(struct in_addr *)&send_iphdr->src));
        chilog(INFO, "913: Send dst: %s", inet_ntoa(*(struct in_addr *)&send_iphdr->dst));
        send_iphdr->cksum = cksum((void *)send_iphdr, sizeof(iphdr_t));


        // Step 5: fill in icmp
        send_icmp->type = icmp_type;
        send_icmp->code = icmp_code;
        send_icmp->chksum = 0;
        send_icmp->echo.identifier = income_icmp->echo.identifier;
        send_icmp->echo.seq_num = income_icmp->echo.seq_num;
        memcpy(send_icmp->echo.payload, income_icmp->echo.payload, incoming_payload_len);
        send_icmp->chksum = cksum((void *)send_icmp, (ICMP_HDR_SIZE + incoming_payload_len));


        // Print the frame
        // chilog_ethernet(DEBUG, send_ethhdr, LOG_OUTBOUND);
        chilog_ip(DEBUG, send_iphdr, LOG_OUTBOUND);
        chilog_icmp(DEBUG, send_icmp, LOG_OUTBOUND);


        // Step 6: send the frame
        chirouter_send_frame(ctx, frame->in_interface, send_frame->raw, send_frame->length);

    }
    else if (icmp_type == ICMPTYPE_DEST_UNREACHABLE)
    {
        /// here!!! 

        // Sending a destination unreachable message
        chilog(DEBUG, "Sending ICMP DESTINATION UNREACHABLE");

        // Step 2: create a new ethernet frame to send
        int send_frame_len = sizeof(ethhdr_t) + sizeof(iphdr_t) + icmp_dest_unreachable_size;
        uint8_t send_frame[send_frame_len];
        memset(send_frame, 0, send_frame_len);

        ethhdr_t *send_ethhdr = (ethhdr_t *)send_frame;
        iphdr_t *send_iphdr = (iphdr_t *)(send_frame + sizeof(ethhdr_t));
        icmp_packet_t *send_icmp = (icmp_packet_t *)(send_frame + sizeof(ethhdr_t) + sizeof(iphdr_t));


        // Step 3: fill in ethhdr
        send_ethhdr->type = htons(ETHERTYPE_IP);
        //memcpy(send_ethhdr->src, frame->in_interface->mac, 6);
        memcpy(send_ethhdr->src, frame->in_interface->mac, 6);
        memcpy(send_ethhdr->dst, income_ethhdr->src , 6);
        // chilog the src and dst
        chilog(INFO, "913: Send src: %02x:%02x:%02x:%02x:%02x:%02x", send_ethhdr->src[0], send_ethhdr->src[1], send_ethhdr->src[2], send_ethhdr->src[3], send_ethhdr->src[4], send_ethhdr->src[5]);
        chilog(INFO, "913: Send dst: %02x:%02x:%02x:%02x:%02x:%02x", send_ethhdr->dst[0], send_ethhdr->dst[1], send_ethhdr->dst[2], send_ethhdr->dst[3], send_ethhdr->dst[4], send_ethhdr->dst[5]);


        // Step 4: fill in iphdr
        send_iphdr->version = VERSION;
        send_iphdr->ihl = IHL;
        send_iphdr->tos = TOS;
        send_iphdr->len = htons(sizeof(iphdr_t) + icmp_dest_unreachable_size);
        send_iphdr->id = income_iphdr->id;
        send_iphdr->off = income_iphdr->off;
        send_iphdr->ttl = TTL; // default value
        send_iphdr->proto = IPPROTO_ICMP;
        send_iphdr->cksum = 0;
        // the source is not the destination of the incoming frame because that frame is unreachable. the source is instead
        send_iphdr->src = frame->in_interface->ip.s_addr;
        //send_iphdr->src = income_iphdr->dst; // check this, icmps intercepeted by the router
        send_iphdr->dst = income_iphdr->src;
        // chilog the src and dst
        chilog(INFO, "913: Send src: %s", inet_ntoa(*(struct in_addr *)&send_iphdr->src));
        chilog(INFO, "913: Send dst: %s", inet_ntoa(*(struct in_addr *)&send_iphdr->dst));
        send_iphdr->cksum = cksum((void *)send_iphdr, sizeof(iphdr_t));


        // Step 5: fill in icmp
        send_icmp->type = icmp_type;
        send_icmp->code = icmp_code;
        send_icmp->chksum = 0;
        send_icmp->dest_unreachable.unused = 0;
        send_icmp->dest_unreachable.next_mtu = 0;
        memcpy(send_icmp->dest_unreachable.payload, income_iphdr, sizeof(iphdr_t) + 8);
        send_icmp->chksum = cksum((void *)send_icmp, (icmp_dest_unreachable_size)); // >

        // Print the frame
        chilog_ip(DEBUG, send_iphdr, LOG_OUTBOUND);
        chilog_icmp(DEBUG, send_icmp, LOG_OUTBOUND);

        // Step 6: send the frame
        chirouter_send_frame(ctx, frame->in_interface, send_frame, send_frame_len);
    }
    else if (icmp_type == ICMPTYPE_TIME_EXCEEDED)
    {
        // Sending a destination unreachable message
        chilog(DEBUG, "Sending ICMP TIME EXCEEDED");

        // Step 2: create a new ethernet frame to send
        ethernet_frame_t *send_frame = calloc(1, sizeof(ethernet_frame_t));
        send_frame->length = sizeof(ethhdr_t) + sizeof(iphdr_t) + icmp_time_exceeded_size;
        send_frame->raw = calloc(1, send_frame->length);

        ethhdr_t *send_ethhdr = (ethhdr_t *)send_frame->raw;
        iphdr_t *send_iphdr = (iphdr_t *)(send_frame->raw + sizeof(ethhdr_t));
        icmp_packet_t *send_icmp = (icmp_packet_t *)(send_frame->raw + sizeof(ethhdr_t) + sizeof(iphdr_t));


        // Step 3: fill in ethhdr
        send_ethhdr->type = htons(ETHERTYPE_IP);
        memcpy(send_ethhdr->src, frame->in_interface->mac, 6);
        memcpy(send_ethhdr->dst, income_ethhdr->src , 6);
        chilog(INFO, "913: Send src: %02x:%02x:%02x:%02x:%02x:%02x", send_ethhdr->src[0], send_ethhdr->src[1], send_ethhdr->src[2], send_ethhdr->src[3], send_ethhdr->src[4], send_ethhdr->src[5]);
        chilog(INFO, "913: Send dst: %02x:%02x:%02x:%02x:%02x:%02x", send_ethhdr->dst[0], send_ethhdr->dst[1], send_ethhdr->dst[2], send_ethhdr->dst[3], send_ethhdr->dst[4], send_ethhdr->dst[5]);

        // Step 4: fill in iphdr
        send_iphdr->version = VERSION;
        send_iphdr->ihl = IHL;
        send_iphdr->tos = TOS; // default value
        send_iphdr->len = htons(sizeof(iphdr_t) + icmp_time_exceeded_size);
        send_iphdr->id = income_iphdr->id;
        send_iphdr->off = income_iphdr->off;
        send_iphdr->ttl = TTL; // default value
        send_iphdr->proto = IPPROTO_ICMP;
        send_iphdr->cksum = 0;
        send_iphdr->src = frame->in_interface->ip.s_addr;
        send_iphdr->dst = income_iphdr->src;
        send_iphdr->cksum = cksum((void *)send_iphdr, sizeof(iphdr_t));


        // Step 5: fill in icmp
        send_icmp->type = icmp_type;
        send_icmp->code = 0;
        send_icmp->chksum = 0;
        send_icmp->time_exceeded.unused = 8;
        memcpy(send_icmp->time_exceeded.payload, income_iphdr, sizeof(iphdr_t) + 8);
        send_icmp->chksum = cksum((void *)send_icmp, (icmp_time_exceeded_size)); // >

        // Print the frame
        // chilog_ethernet(DEBUG, send_ethhdr, LOG_OUTBOUND);
        chilog_ip(DEBUG, send_iphdr, LOG_OUTBOUND);
        chilog_icmp(DEBUG, send_icmp, LOG_OUTBOUND);

        // Step 6: send the frame
        chirouter_send_frame(ctx, frame->in_interface, send_frame->raw, send_frame->length);
    }
    
    return 0;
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
    
    // Accessing parts of the frame for future logging
    ethhdr_t* hdr = (ethhdr_t*) frame->raw;
    iphdr_t* ip_hdr = (iphdr_t*) (frame->raw + sizeof(ethhdr_t));
    arp_packet_t* arp = (arp_packet_t*) (frame->raw + sizeof(ethhdr_t));


    ethhdr_t *ethhdr = (ethhdr_t *)frame->raw;
    uint16_t ethertype = htons(ethhdr->type);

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
        chilog(ERROR, "We do not support these frames");        
    }


    chilog(DEBUG, "-------------------------------------------------------------------------------------------------");

    return 0;
}


