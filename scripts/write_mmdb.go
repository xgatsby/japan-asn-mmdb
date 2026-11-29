package main
import("bufio";"fmt";"net/netip";"os";"strconv";"strings";"github.com/maxmind/mmdbwriter/v2";"github.com/maxmind/mmdbwriter/v2/mmdbtype")
func main(){
 if len(os.Args)!=3{panic("usage: writer input.tsv output.mmdb")}
 w,e:=mmdbwriter.New(mmdbwriter.Options{DatabaseType:"GeoLite2-ASN",Description:map[string]string{"en":"Japan IPv4 ASN origin database from RIPE RIS BGP and Japan GeoIP consensus"},IPVersion:4,RecordSize:24});if e!=nil{panic(e)}
 f,e:=os.Open(os.Args[1]);if e!=nil{panic(e)};defer f.Close()
 s:=bufio.NewScanner(f);s.Buffer(make([]byte,65536),1048576);count:=0
 for s.Scan(){p:=strings.SplitN(s.Text(),"\t",3);if len(p)!=3{panic("invalid TSV")}
  n,e:=netip.ParsePrefix(p[0]);if e!=nil{panic(e)};a,e:=strconv.ParseUint(p[1],10,32);if e!=nil{panic(e)};if !n.Addr().Is4(){panic("non-IPv4")}
  r:=mmdbtype.Map{"autonomous_system_number":mmdbtype.Uint32(a)};if p[2]!=""{r["autonomous_system_organization"]=mmdbtype.String(p[2])}
  if e=w.Insert(n,r);e!=nil{panic(e)};count++
 }
 if e:=s.Err();e!=nil{panic(e)};if count<10000{panic(fmt.Sprintf("too few records: %d",count))}
 o,e:=os.Create(os.Args[2]);if e!=nil{panic(e)};if _,e=w.WriteTo(o);e!=nil{panic(e)};if e=o.Close();e!=nil{panic(e)}
 fmt.Printf("Wrote %d ASN records\n",count)
}
