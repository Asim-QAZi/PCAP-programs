#include<pcap/pcap.h>
#include<stdio.h>

int main(){

struct pcap_if *listdev=NULL,*iterate=NULL;

char errbuf[PCAP_ERRBUF_SIZE]={'\0'};

int retval=pcap_findalldevs(&listdev,errbuf);

if(retval<0||listdev==NULL){

  printf("failed");

}


for(iterate=listdev;iterate;iterate=iterate->next){

    printf("\nNAME: %s\n",iterate->name);

     printf("DESCRIPTIONS: %s\n",iterate->description?iterate->description:"No Description");
    printf("FLAGS: \n");
    if(iterate->flags & PCAP_IF_UP)printf("UP");
    if(iterate->flags & PCAP_IF_RUNNING)printf("RUNNING");
    if(iterate->flags & PCAP_IF_LOOPBACK)printf("LOOPBACK");
    if(iterate->flags & PCAP_IF_WIRELESS)printf("WIRELESS");
    if(iterate->flags & PCAP_IF_CONNECTION_STATUS)printf("CONNECTED");

    printf("\n---------------------------------------\n");
}


pcap_freealldevs(listdev);

}
