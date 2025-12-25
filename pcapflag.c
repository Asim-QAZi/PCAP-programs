#include<stdio.h>
#include<pcap/pcap.h>

int main(){

  struct pcap_if *listdev=NULL,*iterate=NULL;

  char errbuf[PCAP_ERRBUF_SIZE]={'\0'};

  int retvl=pcap_findalldevs(&listdev,errbuf);

  for(iterate=listdev;iterate;iterate=iterate->next){

       printf("\nNAME: %s\n",iterate->name);
       printf("\nDESCRIPTION: %s\n",iterate->description?iterate->description:"NO DESCRIPTION");

       printf("\nFLAGS: ");

     if(iterate->flags & PCAP_IF_UP)printf("UP");
     if(iterate->flags & PCAP_IF_RUNNING)printf("RUNNING");
     if(iterate->flags & PCAP_IF_WIRELESS)printf("WIRELESS");
     if(iterate->flags & PCAP_IF_CONNECTION_STATUS)printf("CONNECTION");

     printf("\n-------------\n");


  }


   pcap_freealldevs(listdev);

}
