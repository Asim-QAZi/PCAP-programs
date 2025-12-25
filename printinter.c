#include<stdio.h>
#include<pcap/pcap.h>

int main(){


struct pcap_if *listdev=NULL,*iterate=NULL;

char errbuf[PCAP_ERRBUF_SIZE]={"\0"};

int retval=pcap_findalldevs(&listdev,errbuf);

for(iterate=listdev;iterate;iterate=iterate->next){

   printf("\t\nNAME: %s",iterate->name);

}

return 0;

}
