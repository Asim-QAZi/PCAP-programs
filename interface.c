#include<pcap/pcap.h>
#include<stdio.h>
int main(){


struct pcap_if *listdev=NULL,*iterate=NULL;

char errbuf[PCAP_ERRBUF_SIZE]={'\0'};

int retval=pcap_findalldevs(&listdev,errbuf);

if(retval==-1||listdev==NULL){

    printf("\nfailed\n");

}

for(iterate=listdev;iterate;iterate=iterate->next){

  printf("\n%s\n",iterate->name);


}

pcap_freealldevs(listdev);

return 0;

}
